"""Disposable loopback TLS fixture; never contacts an external time service."""
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
import socket
import ssl
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.infrastructure.signed_time_source import SignedTimeSource, time_signature_message
from codeaudit.infrastructure.tls_time_transport import TimeEndpoint, TlsTimeTransport


class TlsTimeLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable TLS fixture required.")
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(
            os.environ["CODEAUDIT_TIME_TEST_CERT"], os.environ["CODEAUDIT_TIME_TEST_KEY"],
        )
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(3)
        self.endpoint = TimeEndpoint(
            "127.0.0.1", self.listener.getsockname()[1], "localhost",
            Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
        )

    def serve(self, reply: Callable[[bytes], bytes]) -> bool:
        raw, _ = self.listener.accept()
        with raw:
            raw.settimeout(3)
            try:
                with self.context.wrap_socket(raw, server_side=True) as secured:
                    nonce = bytearray()
                    while len(nonce) < 32:
                        chunk = secured.recv(32 - len(nonce))
                        if not chunk:
                            return False
                        nonce.extend(chunk)
                    secured.sendall(reply(bytes(nonce)))
                    return True
            except ssl.SSLError:
                return False

    def test_signed_time_over_real_tls(self) -> None:
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

        def reply(nonce: bytes) -> bytes:
            # Deliberately synthetic UTC sample: verifies protocol, not accuracy.
            body = nonce + (100).to_bytes(8, "big") + (100).to_bytes(8, "big")
            return body + private.sign(time_signature_message(body))

        with ThreadPoolExecutor(max_workers=1) as pool:
            server = pool.submit(self.serve, reply)
            source = SignedTimeSource(TlsTimeTransport(self.endpoint), public_key=public)
            observation = source.read()
            self.assertIsNotNone(observation)
            if observation is not None:
                self.assertEqual(observation.earliest, 100)
                self.assertTrue(observation.within(not_before=100, expires_at=103))
                self.assertIsInstance(observation, TrustedTimeWindow)
            self.assertTrue(server.result(timeout=4))

    def test_wrong_certificate_authority_denied(self) -> None:
        endpoint = replace(self.endpoint, ca_certificate=Path(
            os.environ["CODEAUDIT_POSTGRES_TEST_OTHER_CA"],
        ))
        with ThreadPoolExecutor(max_workers=1) as pool:
            server = pool.submit(self.serve, lambda nonce: b"x" * 112)
            with self.assertRaises(ssl.SSLError):
                TlsTimeTransport(endpoint)(b"n" * 32)
            self.assertFalse(server.result(timeout=4))

    def test_wrong_hostname_denied(self) -> None:
        endpoint = replace(self.endpoint, hostname="wrong.example")
        with ThreadPoolExecutor(max_workers=1) as pool:
            server = pool.submit(self.serve, lambda nonce: b"x" * 112)
            with self.assertRaises(ssl.SSLError):
                TlsTimeTransport(endpoint)(b"n" * 32)
            self.assertFalse(server.result(timeout=4))

    def test_truncated_tls_frame_denied(self) -> None:
        with ThreadPoolExecutor(max_workers=1) as pool:
            server = pool.submit(self.serve, lambda nonce: b"short")
            with self.assertRaises(ValueError):
                TlsTimeTransport(self.endpoint)(b"n" * 32)
            self.assertTrue(server.result(timeout=4))


if __name__ == "__main__":
    unittest.main()
