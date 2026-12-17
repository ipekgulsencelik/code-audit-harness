"""Real loopback TLS writer views; synthetic topology, not physical fencing."""
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
import socket
import ssl
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from codeaudit.application.failover_evidence import FailoverAssessment
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.domain.wal_continuity import WalCheckpoint, WalNodeSample
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.domain.writer_view import WriterNodeObservation, WriterView
from codeaudit.infrastructure.signed_writer_view import (
    SignedWriterView, SignedWriterViewVerifier, writer_view_message,
)
from codeaudit.infrastructure.tls_time_transport import TimeEndpoint
from codeaudit.infrastructure.tls_writer_view import (
    TlsWriterViewTransport, encode_writer_view_frame,
)


class WriterFixtureServer:
    """One bounded exchange on a private ephemeral loopback listener."""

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

    def serve(self, reply: Callable[[bytes], bytes | None]) -> bool:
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
                    if frame is None:
                        return False
                    secured.sendall(frame[:17])
                    secured.sendall(frame[17:])
                    return True
            except ssl.SSLError:
                return False


class TlsWriterViewLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable TLS fixture required.")
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(
            os.environ["CODEAUDIT_TIME_TEST_CERT"], os.environ["CODEAUDIT_TIME_TEST_KEY"],
        )
        self.checkpoint = WalCheckpoint(123, 2, 100, "sha256:" + "a" * 64)
        self.expected = WriterEpochRecord(
            WriterEpoch("sha256:" + "b" * 64, 2, 2, "a", "b"), self.checkpoint.digest(),
        )
        self.view = WriterView(
            self.expected, WriterNodeObservation("a", WalNodeSample(123, 2, False, 110)),
            WriterNodeObservation("b", WalNodeSample(123, 2, True, 109, 2, 108)), 100, 110,
        )
        self.controller_private = Ed25519PrivateKey.generate()
        self.witness_private = Ed25519PrivateKey.generate()
        self.clock = Mock()
        self.clock.read.return_value = TrustedTimeWindow(104, 105)

    def server(self) -> WriterFixtureServer:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        return WriterFixtureServer(self.context, listener)

    def unavailable(self) -> TimeEndpoint:
        # Keep the address reserved, but never listen: TCP connection refused.
        reserved = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(reserved.close)
        reserved.bind(("127.0.0.1", 0))
        return TimeEndpoint(
            "127.0.0.1", reserved.getsockname()[1], "localhost",
            Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
        )

    def sign(self, challenge: bytes, role: str, private: Ed25519PrivateKey,
             view: WriterView | None = None) -> bytes:
        report = SignedWriterView(self.view if view is None else view, bytes(64))
        signature = private.sign(writer_view_message(report, role=role, challenge=challenge))
        return encode_writer_view_frame(replace(report, signature=signature))

    def controller_reply(self, challenge: bytes) -> bytes:
        return self.sign(challenge, "controller", self.controller_private)

    def witness_reply(self, challenge: bytes) -> bytes:
        return self.sign(challenge, "witness", self.witness_private)

    def verifier(
        self, controller: Callable[[bytes], SignedWriterView],
        witness: Callable[[bytes], SignedWriterView],
    ) -> SignedWriterViewVerifier:
        return SignedWriterViewVerifier(
            controller_key=self.controller_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            witness_key=self.witness_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            clock=self.clock, controller=controller, witness=witness,
        )

    def assess(self, witness_reply: Callable[[bytes], bytes | None],
               *, sent: bool = True) -> FailoverAssessment:
        controller, witness = self.server(), self.server()
        verifier = self.verifier(TlsWriterViewTransport(controller.endpoint),
                                 TlsWriterViewTransport(witness.endpoint))
        with ThreadPoolExecutor(max_workers=2) as pool:
            cjob = pool.submit(controller.serve, self.controller_reply)
            wjob = pool.submit(witness.serve, witness_reply)
            result = verifier.assess(self.expected, self.checkpoint)
            self.assertTrue(cjob.result(timeout=5))
            self.assertEqual(wjob.result(timeout=5), sent)
        return result

    def assert_denied(self, result: FailoverAssessment) -> None:
        self.assertFalse(result.evidence_matched)
        self.assertFalse(result.admission_authorized)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.execution_authorized)

    def test_valid_distinct_signers_over_tls(self) -> None:
        result = self.assess(self.witness_reply)
        self.assertTrue(result.evidence_matched)
        self.assertFalse(result.admission_authorized)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.execution_authorized)

    def test_controller_connection_refused(self) -> None:
        witness = Mock()
        verifier = self.verifier(TlsWriterViewTransport(self.unavailable()), witness)
        self.assert_denied(verifier.assess(self.expected, self.checkpoint))
        witness.assert_not_called()
        self.clock.read.assert_not_called()

    def test_witness_connection_refused(self) -> None:
        controller = self.server()
        verifier = self.verifier(TlsWriterViewTransport(controller.endpoint),
                                 TlsWriterViewTransport(self.unavailable()))
        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(controller.serve, self.controller_reply)
            self.assert_denied(verifier.assess(self.expected, self.checkpoint))
            self.assertTrue(job.result(timeout=5))
        self.clock.read.assert_not_called()

    def test_witness_disconnect_before_response(self) -> None:
        self.assert_denied(self.assess(lambda challenge: None, sent=False))
        self.clock.read.assert_not_called()

    def test_truncated_witness_response(self) -> None:
        self.assert_denied(self.assess(lambda challenge: b"short"))
        self.clock.read.assert_not_called()

    def _assert_stalled_witness_deadline(self) -> None:
        controller, witness = self.server(), self.server()
        observed, release, hold_expired = Event(), Event(), Event()
        timeout_durations: list[float] = []

        def stalled(challenge: bytes) -> None:
            observed.set()
            if not release.wait(4):
                hold_expired.set()
            return None

        witness_transport = TlsWriterViewTransport(witness.endpoint)

        def measure_timeout(challenge: bytes) -> SignedWriterView:
            started = monotonic()
            try:
                return witness_transport(challenge)
            except TimeoutError:
                timeout_durations.append(monotonic() - started)
                raise

        verifier = self.verifier(TlsWriterViewTransport(controller.endpoint), measure_timeout)
        with ThreadPoolExecutor(max_workers=2) as pool:
            cjob = pool.submit(controller.serve, self.controller_reply)
            wjob = pool.submit(witness.serve, stalled)
            try:
                result = verifier.assess(self.expected, self.checkpoint)
                self.assertTrue(observed.is_set())
                self.assertFalse(hold_expired.is_set(),
                                 "Witness hold expired before transport denial.")
                self.assertFalse(wjob.done(), "Witness closed before transport denial.")
                self.assertEqual(len(timeout_durations), 1, "Expected actual transport timeout.")
                # Allow scheduling overhead around the 1.5-second exchange deadline.
                self.assertLess(timeout_durations[0], 2.5)
                self.assert_denied(result)
                self.clock.read.assert_not_called()
            finally:
                release.set()
            self.assertTrue(cjob.result(timeout=5))
            self.assertFalse(wjob.result(timeout=5))

    def test_stalled_witness_deadline(self) -> None:
        self._assert_stalled_witness_deadline()

    def test_deadline_regression_detected(self) -> None:
        # Negative control: an extended deadline must not mistake the fixture's
        # eventual disconnect for timely timeout denial.
        with patch("codeaudit.infrastructure.tls_time_transport._DEADLINE_NS",
                   10_000_000_000):
            with self.assertRaisesRegex(AssertionError, "Witness hold expired"):
                self._assert_stalled_witness_deadline()

    def test_signed_dual_primary(self) -> None:
        conflict = replace(self.view, standby=WriterNodeObservation(
            "b", WalNodeSample(123, 2, False, 110),
        ))
        self.assert_denied(self.assess(
            lambda challenge: self.sign(challenge, "witness", self.witness_private, conflict),
        ))

    def test_signed_stale_epoch(self) -> None:
        old = replace(self.expected, topology=replace(self.expected.topology, epoch=1))
        view = replace(self.view, record=old)
        self.assert_denied(self.assess(
            lambda challenge: self.sign(challenge, "witness", self.witness_private, view),
        ))

    def test_replay_after_disconnection(self) -> None:
        stale = self.witness_reply(b"a" * 32)
        with patch("codeaudit.infrastructure.signed_writer_view.secrets.token_bytes",
                   side_effect=[b"a" * 32, b"b" * 32]):
            self.assertTrue(self.assess(lambda challenge: stale).evidence_matched)
            self.assert_denied(self.assess(lambda challenge: stale))

    def test_wrong_key(self) -> None:
        self.assert_denied(self.assess(
            lambda challenge: self.sign(challenge, "witness", self.controller_private),
        ))

    def test_expired_view(self) -> None:
        self.clock.read.return_value = TrustedTimeWindow(109, 110)
        self.assert_denied(self.assess(self.witness_reply))

    def test_invalid_witness_tls_identity(self) -> None:
        for override in ("ca", "hostname"):
            with self.subTest(override=override):
                controller, witness = self.server(), self.server()
                if override == "ca":
                    endpoint = replace(witness.endpoint, ca_certificate=Path(
                        os.environ["CODEAUDIT_POSTGRES_TEST_OTHER_CA"],
                    ))
                else:
                    endpoint = replace(witness.endpoint, hostname="wrong.example")
                verifier = self.verifier(TlsWriterViewTransport(controller.endpoint),
                                         TlsWriterViewTransport(endpoint))
                with ThreadPoolExecutor(max_workers=2) as pool:
                    cjob = pool.submit(controller.serve, self.controller_reply)
                    wjob = pool.submit(witness.serve, self.witness_reply)
                    self.assert_denied(verifier.assess(self.expected, self.checkpoint))
                    self.assertTrue(cjob.result(timeout=5))
                    self.assertFalse(wjob.result(timeout=5))
        self.clock.read.assert_not_called()


if __name__ == "__main__":
    unittest.main()
