"""Bounded signed fence framing over the dedicated TLS challenge transport."""
from dataclasses import asdict
import json

from ..domain.fence_evidence import FenceObservation, FencePlan
from ..domain.writer_epoch import WriterEpoch, WriterEpochRecord
from .signed_fence_evidence import SignedFenceEvidence
from .tls_time_transport import TimeEndpoint, TlsChallengeTransport

FRAME_BYTES = 2048
_HEADER_BYTES = 4
_SIGNATURE_BYTES = 64
_MAX_PAYLOAD = FRAME_BYTES - _HEADER_BYTES - _SIGNATURE_BYTES


def _payload(report: SignedFenceEvidence) -> bytes:
    return json.dumps(
        asdict(report.observation), sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")


def encode_fence_frame(report: SignedFenceEvidence) -> bytes:
    """Serialize canonical observation, detached signature and zero padding."""
    if type(report) is not SignedFenceEvidence:
        raise ValueError("Invalid signed fence evidence.")
    payload = _payload(report)
    if not 1 <= len(payload) <= _MAX_PAYLOAD:
        raise ValueError("Fence observation exceeds frame.")
    frame = len(payload).to_bytes(_HEADER_BYTES, "big") + payload + report.signature
    return frame.ljust(FRAME_BYTES, b"\x00")


def _record(data: object) -> WriterEpochRecord:
    if type(data) is not dict:
        raise ValueError("Invalid fence record.")
    return WriterEpochRecord(WriterEpoch(**data["topology"]), data["checkpoint"])


def _parse_report(payload: bytes, signature: bytes) -> SignedFenceEvidence:
    data = json.loads(payload.decode("ascii"))
    if type(data) is not dict or type(data.get("plan")) is not dict:
        raise ValueError("Invalid fence payload.")
    plan = data["plan"]
    observation = FenceObservation(
        FencePlan(
            _record(plan["previous"]), _record(plan["proposed"]),
            plan["resource_pin"], plan["hold_id"],
        ),
        data["power_off"], data["restart_inhibited"], data["write_access_revoked"],
        data["not_before"], data["expires_at"],
    )
    report = SignedFenceEvidence(observation, signature)
    if _payload(report) != payload:
        raise ValueError("Noncanonical fence payload.")
    return report


def decode_fence_frame(frame: bytes) -> SignedFenceEvidence:
    """Reject malformed, noncanonical and incorrectly sized frame objects."""
    if type(frame) is not bytes or len(frame) != FRAME_BYTES:
        raise ValueError("Invalid fence frame size.")
    size = int.from_bytes(frame[:_HEADER_BYTES], "big")
    if not 1 <= size <= _MAX_PAYLOAD:
        raise ValueError("Invalid fence payload size.")
    end = _HEADER_BYTES + size
    signature_end = end + _SIGNATURE_BYTES
    if any(frame[signature_end:]):
        raise ValueError("Invalid fence frame padding.")
    try:
        return _parse_report(frame[_HEADER_BYTES:end], frame[end:signature_end])
    except (TypeError, ValueError, KeyError, RecursionError) as exc:
        raise ValueError("Invalid fence payload.") from exc


class TlsFenceTransport:
    """Read one bounded report via a pinned TLS 1.3 server endpoint.

    Pair with SignedFenceVerifier and independently provisioned CA files
    and endpoints. TLS identity and framing do not authenticate the signer
    or establish that an actual fence exists. The shared transport reads
    one fixed frame, without requiring EOF or checking trailing wire data.
    No client certificate, signer service or fence operation is provided.
    """

    def __init__(self, endpoint: TimeEndpoint) -> None:
        self._exchange = TlsChallengeTransport(endpoint, response_bytes=FRAME_BYTES)

    def __call__(self, challenge: bytes) -> SignedFenceEvidence:
        return decode_fence_frame(self._exchange(challenge))
