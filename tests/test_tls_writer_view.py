"""Writer-view codec and mocked TLS transport regressions."""
from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from codeaudit.domain.trust_anchor import MAX_GENERATION, MAX_TIME
from codeaudit.domain.wal_continuity import WalNodeSample
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.domain.writer_view import WriterNodeObservation, WriterView
from codeaudit.infrastructure.signed_writer_view import SignedWriterView
from codeaudit.infrastructure.tls_time_transport import TimeEndpoint
from codeaudit.infrastructure.tls_writer_view import (
    FRAME_BYTES, TlsWriterViewTransport, decode_writer_view_frame, encode_writer_view_frame,
)


class TlsWriterViewTest(unittest.TestCase):
    def setUp(self) -> None:
        record = WriterEpochRecord(
            WriterEpoch("sha256:" + "a" * 64, 2, 2, "node-a", "node-b"),
            "sha256:" + "b" * 64,
        )
        view = WriterView(
            record, WriterNodeObservation("node-a", WalNodeSample(123, 2, False, 110)),
            WriterNodeObservation("node-b", WalNodeSample(123, 2, True, 109, 2, 108)),
            100, 110,
        )
        self.report = SignedWriterView(view, bytes(range(64)))
        self.frame = encode_writer_view_frame(self.report)
        self.endpoint = TimeEndpoint("127.0.0.1", 55436, "writer.example", Path("/trusted/ca.pem"))

    def payload(self) -> bytes:
        size = int.from_bytes(self.frame[:4], "big")
        return self.frame[4:4 + size]

    def frame_for(self, payload: bytes) -> bytes:
        return (len(payload).to_bytes(4, "big") + payload + self.report.signature).ljust(
            FRAME_BYTES, b"\x00",
        )

    def test_round_trip(self) -> None:
        self.assertEqual(len(self.frame), FRAME_BYTES)
        self.assertEqual(decode_writer_view_frame(self.frame), self.report)

    def test_maximum_bounded_view_fits(self) -> None:
        pos = 2**64 - 1
        timeline = 2**32 - 1
        topology = WriterEpoch("sha256:" + "a" * 64, MAX_GENERATION, timeline, "a" * 64, "b" * 64)
        view = WriterView(
            WriterEpochRecord(topology, "sha256:" + "b" * 64),
            WriterNodeObservation(topology.primary, WalNodeSample(pos, timeline, False, pos)),
            WriterNodeObservation(topology.standby,
                                  WalNodeSample(pos, timeline, True, pos, timeline, pos)),
            MAX_TIME - 10, MAX_TIME,
        )
        report = replace(self.report, view=view)
        self.assertEqual(decode_writer_view_frame(encode_writer_view_frame(report)), report)

    def test_bad_size_and_padding(self) -> None:
        for frame in (self.frame[:-1], self.frame + b"x", self.frame[:-1] + b"x"):
            with self.subTest(length=len(frame)), self.assertRaises(ValueError):
                decode_writer_view_frame(frame)

    def test_bad_payload_length(self) -> None:
        for size in (0, FRAME_BYTES, 2**32 - 1):
            with self.subTest(size=size), self.assertRaises(ValueError):
                decode_writer_view_frame(size.to_bytes(4, "big") + self.frame[4:])

    def test_noncanonical_payloads(self) -> None:
        payload = self.payload()
        for malformed in (b" " + payload, payload[:-1] + b',"extra":1}',
                          payload[:-1] + b',"not_before":100}', b"[]", b"\xff"):
            with self.subTest(payload=malformed), self.assertRaises(ValueError):
                decode_writer_view_frame(self.frame_for(malformed))

    def test_nested_extra_or_missing_field(self) -> None:
        for extra in (True, False):
            data = json.loads(self.payload())
            if extra:
                data["primary"]["sample"]["extra"] = 1
            else:
                del data["primary"]["sample"]["receiver_timeline"]
            payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                decode_writer_view_frame(self.frame_for(payload))

    def test_invalid_roles_and_time(self) -> None:
        for field, value in (("in_recovery", 0), ("flush_lsn", True), ("system_identifier", 0)):
            data = json.loads(self.payload())
            data["primary"]["sample"][field] = value
            payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
            with self.subTest(field=field), self.assertRaises(ValueError):
                decode_writer_view_frame(self.frame_for(payload))
        data = json.loads(self.payload())
        data["expires_at"] = 111
        payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
        with self.assertRaises(ValueError):
            decode_writer_view_frame(self.frame_for(payload))

    def test_transport_fragmented_frame(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as context, \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket") as connect, \
                patch("codeaudit.infrastructure.tls_time_transport.monotonic_ns", return_value=0):
            secured = Mock()
            context.return_value.wrap_socket.return_value.__enter__.return_value = secured
            secured.recv.side_effect = [self.frame[:10], self.frame[10:]]
            self.assertEqual(TlsWriterViewTransport(self.endpoint)(bytes(32)), self.report)
            raw = connect.return_value.__enter__.return_value
            raw.connect.assert_called_once_with(("127.0.0.1", 55436))
            context.return_value.wrap_socket.assert_called_once_with(
                raw, server_hostname="writer.example",
            )
            secured.sendall.assert_called_once_with(bytes(32))
            self.assertEqual([call.args[0] for call in secured.recv.call_args_list],
                             [FRAME_BYTES, FRAME_BYTES - 10])

    def test_transport_truncated_frame(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as context, \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket"), \
                patch("codeaudit.infrastructure.tls_time_transport.monotonic_ns", return_value=0):
            secured = Mock()
            context.return_value.wrap_socket.return_value.__enter__.return_value = secured
            secured.recv.side_effect = [self.frame[:10], b""]
            with self.assertRaises(ValueError):
                TlsWriterViewTransport(self.endpoint)(bytes(32))

    def test_transport_deadline_not_reset(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as context, \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket"), \
                patch("codeaudit.infrastructure.tls_time_transport.monotonic_ns",
                      side_effect=[0, 0, 0, 0, 0, 1_500_000_000]):
            secured = Mock()
            context.return_value.wrap_socket.return_value.__enter__.return_value = secured
            secured.recv.return_value = self.frame[:10]
            with self.assertRaises(TimeoutError):
                TlsWriterViewTransport(self.endpoint)(bytes(32))
            secured.recv.assert_called_once_with(FRAME_BYTES)
