"""Fence evidence codec and mocked TLS transport regressions."""
from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from codeaudit.domain.fence_evidence import FenceObservation, FencePlan
from codeaudit.domain.trust_anchor import MAX_GENERATION, MAX_TIME
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.infrastructure.signed_fence_evidence import SignedFenceEvidence
from codeaudit.infrastructure.tls_time_transport import TimeEndpoint
from codeaudit.infrastructure.tls_fence_evidence import (
    FRAME_BYTES, TlsFenceTransport, decode_fence_frame, encode_fence_frame,
)


class TlsFenceEvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        namespace = "sha256:" + "a" * 64
        previous = WriterEpochRecord(
            WriterEpoch(namespace, 1, 1, "node-a", "node-b"), "sha256:" + "b" * 64,
        )
        proposed = WriterEpochRecord(
            WriterEpoch(namespace, 2, 2, "node-b", "node-c"), "sha256:" + "c" * 64,
        )
        plan = FencePlan(previous, proposed, "sha256:" + "d" * 64, "sha256:" + "e" * 64)
        self.report = SignedFenceEvidence(
            FenceObservation(plan, True, True, True, 100, 110), bytes(range(64)),
        )
        self.frame = encode_fence_frame(self.report)
        self.endpoint = TimeEndpoint("127.0.0.1", 55436, "fence.example", Path("/trusted/ca.pem"))

    def payload(self) -> bytes:
        size = int.from_bytes(self.frame[:4], "big")
        return self.frame[4:4 + size]

    def frame_for(self, payload: bytes) -> bytes:
        return (len(payload).to_bytes(4, "big") + payload + self.report.signature).ljust(
            FRAME_BYTES, b"\x00",
        )

    def test_round_trip(self) -> None:
        self.assertEqual(len(self.frame), FRAME_BYTES)
        self.assertEqual(decode_fence_frame(self.frame), self.report)

    def test_maximum_bounded_observation_fits(self) -> None:
        namespace = "sha256:" + "a" * 64
        timeline = 2**32 - 1
        previous = WriterEpochRecord(
            WriterEpoch(namespace, MAX_GENERATION - 1, timeline - 1, "a" * 64, "b" * 64),
            "sha256:" + "b" * 64,
        )
        proposed = WriterEpochRecord(
            WriterEpoch(namespace, MAX_GENERATION, timeline, "b" * 64, "c" * 64),
            "sha256:" + "c" * 64,
        )
        plan = replace(self.report.observation.plan, previous=previous, proposed=proposed)
        observation = FenceObservation(plan, False, False, False, MAX_TIME - 10, MAX_TIME)
        report = replace(self.report, observation=observation)
        self.assertEqual(decode_fence_frame(encode_fence_frame(report)), report)

    def test_bad_size_and_padding(self) -> None:
        for frame in (self.frame[:-1], self.frame + b"x", self.frame[:-1] + b"x",
                      bytearray(self.frame)):
            with self.subTest(length=len(frame)), self.assertRaises(ValueError):
                decode_fence_frame(frame)

    def test_bad_payload_length(self) -> None:
        for size in (0, FRAME_BYTES, 2**32 - 1):
            with self.subTest(size=size), self.assertRaises(ValueError):
                decode_fence_frame(size.to_bytes(4, "big") + self.frame[4:])

    def test_noncanonical_payloads(self) -> None:
        payload = self.payload()
        for malformed in (b" " + payload, payload[:-1] + b',"extra":1}',
                          payload[:-1] + b',"not_before":100}', b"[]", b"\xff"):
            with self.subTest(payload=malformed), self.assertRaises(ValueError):
                decode_fence_frame(self.frame_for(malformed))

    def test_nested_extra_missing_and_duplicate_field(self) -> None:
        for case in ("extra", "missing", "duplicate"):
            data = json.loads(self.payload())
            if case == "extra":
                data["plan"]["previous"]["extra"] = 1
            elif case == "missing":
                del data["plan"]["proposed"]["checkpoint"]
            payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
            if case == "duplicate":
                payload = payload.replace(b'"epoch":1', b'"epoch":1,"epoch":1', 1)
            with self.subTest(case=case), self.assertRaises(ValueError):
                decode_fence_frame(self.frame_for(payload))

    def test_invalid_controls_time_and_transition(self) -> None:
        for field, value in (("power_off", 1), ("restart_inhibited", "true"),
                             ("write_access_revoked", None), ("not_before", True),
                             ("expires_at", 111)):
            data = json.loads(self.payload())
            data[field] = value
            payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
            with self.subTest(field=field), self.assertRaises(ValueError):
                decode_fence_frame(self.frame_for(payload))
        data = json.loads(self.payload())
        data["plan"]["proposed"]["topology"]["epoch"] = 3
        payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
        with self.assertRaises(ValueError):
            decode_fence_frame(self.frame_for(payload))

    def test_invalid_nested_shapes_and_identities(self) -> None:
        for field, value in (("previous", []), ("proposed", None),
                             ("resource_pin", "node-a"), ("hold_id", "")):
            data = json.loads(self.payload())
            data["plan"][field] = value
            payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
            with self.subTest(field=field), self.assertRaises(ValueError):
                decode_fence_frame(self.frame_for(payload))

    def test_transport_fragmented_frame(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as context, \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket") as connect, \
                patch("codeaudit.infrastructure.tls_time_transport.monotonic_ns", return_value=0):
            secured = Mock()
            context.return_value.wrap_socket.return_value.__enter__.return_value = secured
            secured.recv.side_effect = [self.frame[:10], self.frame[10:]]
            self.assertEqual(TlsFenceTransport(self.endpoint)(bytes(32)), self.report)
            raw = connect.return_value.__enter__.return_value
            raw.connect.assert_called_once_with(("127.0.0.1", 55436))
            context.return_value.wrap_socket.assert_called_once_with(
                raw, server_hostname="fence.example",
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
                TlsFenceTransport(self.endpoint)(bytes(32))

    def test_transport_deadline_not_reset(self) -> None:
        with patch("codeaudit.infrastructure.tls_time_transport.ssl.SSLContext") as context, \
                patch("codeaudit.infrastructure.tls_time_transport.socket.socket"), \
                patch("codeaudit.infrastructure.tls_time_transport.monotonic_ns",
                      side_effect=[0, 0, 0, 0, 0, 1_500_000_000]):
            secured = Mock()
            context.return_value.wrap_socket.return_value.__enter__.return_value = secured
            secured.recv.return_value = self.frame[:10]
            with self.assertRaises(TimeoutError):
                TlsFenceTransport(self.endpoint)(bytes(32))
            secured.recv.assert_called_once_with(FRAME_BYTES)
