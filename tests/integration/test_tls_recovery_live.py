"""Live loopback TLS and Ed25519 recovery evidence; no external services."""
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
import socket
import ssl
import unittest
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from codeaudit.application.failover_evidence import FailoverAssessment
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.domain.writer_epoch import RecoveryObservation, WriterEpoch, WriterEpochRecord
from codeaudit.infrastructure.signed_recovery_evidence import (
    SignedRecoveryReport, SignedRecoveryVerifier, recovery_signature_message,
)
from codeaudit.infrastructure.tls_recovery_transport import (
    TlsRecoveryTransport, encode_recovery_frame,
)
from codeaudit.infrastructure.tls_time_transport import TimeEndpoint


class LoopbackRecoveryServer:
    """One bounded test-only exchange, using a disposable runner certificate."""

    def __init__(self, context: ssl.SSLContext, listener: socket.socket) -> None:
        self.context = context
        self.listener = listener
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(4)
        self.endpoint = TimeEndpoint(
            "127.0.0.1", listener.getsockname()[1], "localhost",
            Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
        )

    def serve(self, reply: Callable[[bytes], bytes]) -> bool:
        raw, _ = self.listener.accept()
        with raw:
            raw.settimeout(3)
            try:
                with self.context.wrap_socket(raw, server_side=True) as secured:
                    challenge = bytearray()
                    while len(challenge) < 32:
                        chunk = secured.recv(32 - len(challenge))
                        if not chunk:
                            return False
                        challenge.extend(chunk)
                    frame = reply(bytes(challenge))
                    secured.sendall(frame[:17])
                    secured.sendall(frame[17:])
                    return True
            except ssl.SSLError:
                return False


class TlsRecoveryLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable TLS fixture required.")
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(
            os.environ["CODEAUDIT_TIME_TEST_CERT"], os.environ["CODEAUDIT_TIME_TEST_KEY"],
        )
        namespace = "sha256:" + "a" * 64
        self.previous = WriterEpochRecord(
            WriterEpoch(namespace, 1, 1, "node-a", "node-b"), "sha256:" + "b" * 64,
        )
        self.proposed = WriterEpochRecord(
            WriterEpoch(namespace, 2, 2, "node-b", "node-c"), "sha256:" + "c" * 64,
        )
        self.report = SignedRecoveryReport(
            RecoveryObservation(
                self.previous.topology, self.proposed.topology, self.proposed.checkpoint,
                True, True, True, True, True, True,
            ), 100, 160, bytes(64),
        )
        self.controller_private = Ed25519PrivateKey.generate()
        self.witness_private = Ed25519PrivateKey.generate()
        self.clock = Mock()
        self.clock.read.return_value = TrustedTimeWindow(150, 151)

    def server(self) -> LoopbackRecoveryServer:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        return LoopbackRecoveryServer(self.context, listener)

    def sign(self, challenge: bytes, role: str, private: Ed25519PrivateKey) -> SignedRecoveryReport:
        signature = private.sign(recovery_signature_message(
            self.report, role=role, challenge=challenge, previous=self.previous,
        ))
        return replace(self.report, signature=signature)

    def controller_reply(self, challenge: bytes) -> bytes:
        return encode_recovery_frame(self.sign(challenge, "controller", self.controller_private))

    def witness_reply(self, challenge: bytes) -> bytes:
        return encode_recovery_frame(self.sign(challenge, "witness", self.witness_private))

    def assess(self, witness_reply: Callable[[bytes], bytes]) -> FailoverAssessment:
        controller = self.server()
        witness = self.server()
        verifier = SignedRecoveryVerifier(
            controller_key=self.controller_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            witness_key=self.witness_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            clock=self.clock,
            controller=TlsRecoveryTransport(controller.endpoint),
            witness=TlsRecoveryTransport(witness.endpoint),
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            controller_job = pool.submit(controller.serve, self.controller_reply)
            witness_job = pool.submit(witness.serve, witness_reply)
            result = verifier.assess(self.previous, self.proposed)
            self.assertTrue(controller_job.result(timeout=5))
            self.assertTrue(witness_job.result(timeout=5))
        return result

    def test_two_signed_reports_over_real_tls(self) -> None:
        result = self.assess(self.witness_reply)
        self.assertTrue(result.evidence_matched)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.admission_authorized)
        self.assertFalse(result.execution_authorized)

    def test_replayed_challenge_denied_over_real_tls(self) -> None:
        # Capture a report for a different challenge, not the verifier's nonce.
        stale_frame = self.witness_reply(bytes(32))
        result = self.assess(lambda challenge: stale_frame)
        self.assertFalse(result.evidence_matched)

    def test_wrong_signing_key_denied_over_valid_tls(self) -> None:
        def reply(challenge: bytes) -> bytes:
            return encode_recovery_frame(self.sign(challenge, "witness", self.controller_private))
        self.assertFalse(self.assess(reply).evidence_matched)

    def test_expired_reports_denied_over_valid_tls(self) -> None:
        self.clock.read.return_value = TrustedTimeWindow(159, 160)
        self.assertFalse(self.assess(self.witness_reply).evidence_matched)

    def test_wrong_certificate_authority_denied(self) -> None:
        server = self.server()
        endpoint = replace(server.endpoint, ca_certificate=Path(
            os.environ["CODEAUDIT_POSTGRES_TEST_OTHER_CA"],
        ))
        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(server.serve, self.witness_reply)
            with self.assertRaises(ssl.SSLError):
                TlsRecoveryTransport(endpoint)(bytes(32))
            self.assertFalse(job.result(timeout=5))

    def test_wrong_hostname_denied(self) -> None:
        server = self.server()
        endpoint = replace(server.endpoint, hostname="wrong.example")
        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(server.serve, self.witness_reply)
            with self.assertRaises(ssl.SSLError):
                TlsRecoveryTransport(endpoint)(bytes(32))
            self.assertFalse(job.result(timeout=5))

    def test_truncated_frame_denied(self) -> None:
        server = self.server()
        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(server.serve, lambda challenge: b"short")
            with self.assertRaises(ValueError):
                TlsRecoveryTransport(server.endpoint)(bytes(32))
            self.assertTrue(job.result(timeout=5))


if __name__ == "__main__":
    unittest.main()
