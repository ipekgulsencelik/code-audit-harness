"""Challenge-response clock tests using genuine Ed25519 signatures."""
import os
import unittest
from unittest.mock import Mock, patch

from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.infrastructure.signed_time_source import SignedTimeSource, time_signature_message

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    if os.environ.get("CODEAUDIT_REQUIRE_ED25519") == "1":
        raise
    HAS_ED25519 = False
else:
    HAS_ED25519 = True


class SignedTimeBoundaryTest(unittest.TestCase):
    def test_invalid_key_shape(self) -> None:
        with self.assertRaises(ValueError):
            SignedTimeSource(Mock(), public_key=b"short")

    def test_missing_crypto_denied(self) -> None:
        exchange = Mock()
        source = SignedTimeSource(exchange, public_key=b"a" * 32)
        with patch.dict("sys.modules", {
            "cryptography": None,
            "cryptography.hazmat.primitives.asymmetric.ed25519": None,
        }):
            self.assertIsNone(source.read())
        exchange.assert_not_called()

    def test_domain_separation(self) -> None:
        self.assertEqual(time_signature_message(b"a" * 48),
                         b"codeaudit:trusted-time:v1\x00" + b"a" * 48)
        with self.assertRaises(ValueError):
            time_signature_message(b"a" * 47)


@unittest.skipUnless(HAS_ED25519, "optional Ed25519 backend unavailable")
class SignedTimeSourceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.exchange = Mock(side_effect=self.response)
        self.monotonic = Mock(side_effect=[0, 100_000_000])
        self.source = SignedTimeSource(
            self.exchange, public_key=self.public, monotonic=self.monotonic,
        )

    def response(self, nonce: bytes, earliest: int = 100, latest: int = 101) -> bytes:
        body = nonce + earliest.to_bytes(8, "big") + latest.to_bytes(8, "big")
        return body + self.private.sign(time_signature_message(body))

    def test_signed_observation_widens_for_delay(self) -> None:
        self.assertEqual(self.source.read(), TrustedTimeWindow(100, 102))
        nonce = self.exchange.call_args.args[0]
        self.assertEqual(len(nonce), 32)

    def test_replayed_response_denied(self) -> None:
        self.monotonic.side_effect = [0, 1, 2, 3]
        self.exchange.side_effect = None
        self.exchange.return_value = self.response(b"a" * 32)
        with patch("codeaudit.infrastructure.signed_time_source.secrets.token_bytes",
                   side_effect=[b"a" * 32, b"b" * 32]):
            self.assertIsNotNone(self.source.read())
            self.assertIsNone(self.source.read())

    def test_tampered_signed_time_denied(self) -> None:
        def tampered(nonce: bytes) -> bytes:
            response = self.response(nonce)
            return response[:47] + bytes([response[47] ^ 1]) + response[48:]
        self.exchange.side_effect = tampered
        self.assertIsNone(self.source.read())

    def test_wrong_signing_key_denied(self) -> None:
        other = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        source = SignedTimeSource(self.exchange, public_key=other, monotonic=self.monotonic)
        self.assertIsNone(source.read())

    def test_wrong_signature_domain_denied(self) -> None:
        def wrong_domain(nonce: bytes) -> bytes:
            body = nonce + (100).to_bytes(8, "big") + (101).to_bytes(8, "big")
            return body + self.private.sign(b"another-protocol\x00" + body)
        self.exchange.side_effect = wrong_domain
        self.assertIsNone(self.source.read())

    def test_excess_uncertainty_denied(self) -> None:
        self.exchange.side_effect = lambda nonce: self.response(nonce, 100, 102)
        self.assertIsNone(self.source.read())

    def test_slow_response_denied(self) -> None:
        self.monotonic.side_effect = [0, 2_000_000_001]
        self.assertIsNone(self.source.read())

    def test_monotonic_regression_denied(self) -> None:
        self.monotonic.side_effect = [10, 9]
        self.assertIsNone(self.source.read())

    def test_wrong_length_denied(self) -> None:
        self.exchange.side_effect = lambda nonce: self.response(nonce) + b"x"
        self.assertIsNone(self.source.read())

    def test_transport_failure_denied(self) -> None:
        self.exchange.side_effect = OSError("unavailable")
        self.assertIsNone(self.source.read())

    def test_signed_invalid_interval_denied(self) -> None:
        self.exchange.side_effect = lambda nonce: self.response(nonce, 101, 100)
        self.assertIsNone(self.source.read())
