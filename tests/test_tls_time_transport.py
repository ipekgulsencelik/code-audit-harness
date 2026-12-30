"""Unit-level transport policy and deadline tests."""
from dataclasses import replace
from pathlib import Path
from typing import Any
import unittest
from unittest.mock import Mock, patch

from codeaudit.infrastructure.tls_time_transport import TimeEndpoint, TlsTimeTransport


class TlsTimeTransportTest(unittest.TestCase):
    def setUp(self) -> None:
        self.endpoint = TimeEndpoint("127.0.0.1", 55435, "time.example", Path("/trusted/ca.pem"))

    def test_endpoint_validation(self) -> None:
        cases: tuple[dict[str, Any], ...] = (
            {"address": "example.com"}, {"address": "127.1"},
            {"address": "::1"}, {"port": True}, {"port": 0},
            {"hostname": "https://time.example"}, {"hostname": "bad..example"},
            {"hostname": "-bad.example"}, {"ca_certificate": Path("ca.pem")},
            {"ca_certificate": Path("/trusted/../ca.pem")},
        )
        for changes in cases:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(self.endpoint, **changes)

    def test_invalid_nonce_denied_before_connect(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext"), \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket") as connect:
            transport = TlsTimeTransport(self.endpoint)
            with self.assertRaises(ValueError):
                transport(b"short")
            connect.assert_not_called()

    def test_fragmented_response_and_bounded_reads(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as ssl_context, \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket") as connect, \
                patch("codeaudit.infrastructure.tls_time_transport.monotonic_ns", return_value=0):
            secured = Mock()
            ssl_context.return_value.wrap_socket.return_value.__enter__.return_value = secured
            secured.recv.side_effect = [b"a" * 10, b"b" * 102]
            transport = TlsTimeTransport(self.endpoint)
            self.assertEqual(transport(b"n" * 32), b"a" * 10 + b"b" * 102)
            raw = connect.return_value.__enter__.return_value
            raw.connect.assert_called_once_with(("127.0.0.1", 55435))
            ssl_context.return_value.wrap_socket.assert_called_once_with(
                raw, server_hostname="time.example",
            )
            secured.sendall.assert_called_once_with(b"n" * 32)
            self.assertEqual([call.args[0] for call in secured.recv.call_args_list], [112, 102])

    def test_truncated_response_denied(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as ssl_context, \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket"), \
                patch("codeaudit.infrastructure.tls_time_transport.monotonic_ns", return_value=0):
            secured = Mock()
            ssl_context.return_value.wrap_socket.return_value.__enter__.return_value = secured
            secured.recv.side_effect = [b"a", b""]
            with self.assertRaises(ValueError):
                TlsTimeTransport(self.endpoint)(b"n" * 32)

    def test_total_deadline_is_not_reset_between_fragments(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as ssl_context, \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket"), \
                patch("codeaudit.infrastructure.tls_time_transport.monotonic_ns",
                      side_effect=[0, 0, 0, 0, 0, 1_500_000_000]):
            secured = Mock()
            ssl_context.return_value.wrap_socket.return_value.__enter__.return_value = secured
            secured.recv.return_value = b"a"
            with self.assertRaises(TimeoutError):
                TlsTimeTransport(self.endpoint)(b"n" * 32)
            secured.recv.assert_called_once_with(112)

    def test_certificate_loading_failure_denied(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as context:
            context.return_value.load_verify_locations.side_effect = OSError("missing CA")
            with self.assertRaises(OSError):
                TlsTimeTransport(self.endpoint)
