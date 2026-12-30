"""Bounded writer-view framing over the existing dedicated TLS transport."""
from dataclasses import asdict
import json

from ..domain.wal_continuity import WalNodeSample
from ..domain.writer_epoch import WriterEpoch, WriterEpochRecord
from ..domain.writer_view import WriterNodeObservation, WriterView
from .signed_writer_view import SignedWriterView
from .tls_time_transport import TimeEndpoint, TlsChallengeTransport

FRAME_BYTES = 2048
_HEADER_BYTES = 4
_SIGNATURE_BYTES = 64
_MAX_PAYLOAD = FRAME_BYTES - _HEADER_BYTES - _SIGNATURE_BYTES


def _payload(report: SignedWriterView) -> bytes:
    return json.dumps(
        asdict(report.view), sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")


def encode_writer_view_frame(report: SignedWriterView) -> bytes:
    """Serialize canonical view, detached signature and zero padding."""
    if type(report) is not SignedWriterView:
        raise ValueError("Invalid signed writer view.")
    payload = _payload(report)
    if not 1 <= len(payload) <= _MAX_PAYLOAD:
        raise ValueError("Writer view exceeds frame.")
    frame = len(payload).to_bytes(_HEADER_BYTES, "big") + payload + report.signature
    return frame.ljust(FRAME_BYTES, b"\x00")


def _node(data: object) -> WriterNodeObservation:
    if type(data) is not dict:
        raise ValueError("Invalid node payload.")
    return WriterNodeObservation(data["node"], WalNodeSample(**data["sample"]))


def _parse_report(payload: bytes, signature: bytes) -> SignedWriterView:
    data = json.loads(payload.decode("ascii"))
    if type(data) is not dict or type(data.get("record")) is not dict:
        raise ValueError("Invalid writer view payload.")
    record = data["record"]
    view = WriterView(
        WriterEpochRecord(WriterEpoch(**record["topology"]), record["checkpoint"]),
        _node(data["primary"]), _node(data["standby"]),
        data["not_before"], data["expires_at"],
    )
    report = SignedWriterView(view, signature)
    if _payload(report) != payload:
        raise ValueError("Noncanonical writer view payload.")
    return report


def decode_writer_view_frame(frame: bytes) -> SignedWriterView:
    """Reject malformed, noncanonical and incorrectly sized frame objects."""
    if type(frame) is not bytes or len(frame) != FRAME_BYTES:
        raise ValueError("Invalid writer view frame size.")
    size = int.from_bytes(frame[:_HEADER_BYTES], "big")
    if not 1 <= size <= _MAX_PAYLOAD:
        raise ValueError("Invalid writer view payload size.")
    end = _HEADER_BYTES + size
    signature_end = end + _SIGNATURE_BYTES
    if any(frame[signature_end:]):
        raise ValueError("Invalid writer view frame padding.")
    try:
        return _parse_report(frame[_HEADER_BYTES:end], frame[end:signature_end])
    except (TypeError, ValueError, KeyError, RecursionError) as exc:
        raise ValueError("Invalid writer view payload.") from exc


class TlsWriterViewTransport:
    """Read one bounded report via the pinned TLS 1.3 server endpoint.

    Use independently provisioned endpoints and CA files and pair with
    SignedWriterViewVerifier. TLS server identity and framing alone do not
    authenticate the signer or prove the reported facts. The shared transport
    reads exactly one frame and does not require EOF after that frame.
    No client certificate, signer service or authorization is provided.
    """

    def __init__(self, endpoint: TimeEndpoint) -> None:
        self._exchange = TlsChallengeTransport(endpoint, response_bytes=FRAME_BYTES)

    def __call__(self, challenge: bytes) -> SignedWriterView:
        return decode_writer_view_frame(self._exchange(challenge))
