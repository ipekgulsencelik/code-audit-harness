"""Recovery framing and shared TLS policy regression tests."""
from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from codeaudit.domain.writer_epoch import RecoveryObservation, WriterEpoch
from codeaudit.infrastructure.signed_recovery_evidence import SignedRecoveryReport
from codeaudit.infrastructure.tls_recovery_transport import (
    FRAME_BYTES, TlsRecoveryTransport, decode_recovery_frame, encode_recovery_frame,
)
from codeaudit.infrastructure.tls_time_transport import TimeEndpoint


class TlsRecoveryTransportTest(unittest.TestCase):
    def setUp(self) -> None:
        namespace = "sha256:" + "a" * 64
        self.report = SignedRecoveryReport(
            RecoveryObservation(
                WriterEpoch(namespace, 1, 1, "node-a", "node-b"),
                WriterEpoch(namespace, 2, 2, "node-b", "node-c"),
                "sha256:" + "b" * 64, True, True, True, True, True, True,
            ), 100, 160, bytes(range(64)),
        )
        self.frame = encode_recovery_frame(self.report)
        self.endpoint = TimeEndpoint("127.0.0.1", 55436, "recovery.example", Path("/trusted/ca.pem"))

    def payload(self) -> bytes:
        length = int.from_bytes(self.frame[:4], "big")
        return self.frame[4:4 + length]

    def frame_for(self, payload: bytes) -> bytes:
        return (len(payload).to_bytes(4, "big") + payload + self.report.signature).ljust(
            FRAME_BYTES, b"\x00",
        )

    def test_round_trip(self) -> None:
        self.assertEqual(len(self.frame), FRAME_BYTES)
        self.assertEqual(decode_recovery_frame(self.frame), self.report)

    def test_wrong_length_and_padding_denied(self) -> None:
        for frame in (self.frame[:-1], self.frame + b"x", self.frame[:-1] + b"x"):
            with self.subTest(length=len(frame)), self.assertRaises(ValueError):
                decode_recovery_frame(frame)

    def test_bad_payload_size_denied(self) -> None:
        for size in (0, FRAME_BYTES, 2**32 - 1):
            with self.subTest(size=size), self.assertRaises(ValueError):
                decode_recovery_frame(size.to_bytes(4, "big") + self.frame[4:])

    def test_noncanonical_payloads_denied(self) -> None:
        payload = self.payload()
        for malformed in (b" " + payload, payload[:-1] + b',"extra":1}',
                          payload[:-1] + b',"not_before":100}', b"[]", b"\xff"):
            with self.subTest(payload=malformed), self.assertRaises(ValueError):
                decode_recovery_frame(self.frame_for(malformed))

    def test_nonboolean_control_denied(self) -> None:
        data = json.loads(self.payload())
        data["observation"]["old_primary_fenced"] = 1
        payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
        with self.assertRaises(ValueError):
            decode_recovery_frame(self.frame_for(payload))

    def test_maximum_node_ids_fit(self) -> None:
        before = replace(self.report.observation.previous, primary="a" * 64, standby="b" * 64)
        after = replace(self.report.observation.proposed, primary="b" * 64, standby="c" * 64)
        report = replace(self.report, observation=replace(
            self.report.observation, previous=before, proposed=after,
        ))
        self.assertEqual(decode_recovery_frame(encode_recovery_frame(report)), report)

    def test_fragmented_tls_frame(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as context, \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket") as connect, \
                patch("codeaudit.infrastructure.tls_time_transport.monotonic_ns", return_value=0):
            secured = Mock()
            context.return_value.wrap_socket.return_value.__enter__.return_value = secured
            secured.recv.side_effect = [self.frame[:10], self.frame[10:]]
            self.assertEqual(TlsRecoveryTransport(self.endpoint)(bytes(32)), self.report)
            raw = connect.return_value.__enter__.return_value
            context.return_value.wrap_socket.assert_called_once_with(
                raw, server_hostname="recovery.example",
            )
            secured.sendall.assert_called_once_with(bytes(32))
            self.assertEqual([call.args[0] for call in secured.recv.call_args_list],
                             [FRAME_BYTES, FRAME_BYTES - 10])

    def test_truncated_tls_frame_denied(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as context, \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket"), \
                patch("codeaudit.infrastructure.tls_time_transport.monotonic_ns", return_value=0):
            secured = Mock()
            context.return_value.wrap_socket.return_value.__enter__.return_value = secured
            secured.recv.side_effect = [self.frame[:10], b""]
            with self.assertRaises(ValueError):
                TlsRecoveryTransport(self.endpoint)(bytes(32))

    def test_deadline_not_reset_between_fragments(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as context, \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket"), \
                patch("codeaudit.infrastructure.tls_time_transport.monotonic_ns",
                      side_effect=[0, 0, 0, 0, 0, 1_500_000_000]):
            secured = Mock()
            context.return_value.wrap_socket.return_value.__enter__.return_value = secured
            secured.recv.return_value = self.frame[:10]
            with self.assertRaises(TimeoutError):
                TlsRecoveryTransport(self.endpoint)(bytes(32))
            secured.recv.assert_called_once_with(FRAME_BYTES)
