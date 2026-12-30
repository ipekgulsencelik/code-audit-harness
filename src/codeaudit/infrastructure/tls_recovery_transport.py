"""Bounded TLS recovery frame transport; signatures are verified separately."""
from dataclasses import asdict
import json

from ..domain.writer_epoch import RecoveryObservation, WriterEpoch
from .signed_recovery_evidence import SignedRecoveryReport
from .tls_time_transport import TimeEndpoint, TlsChallengeTransport

FRAME_BYTES = 2048
_HEADER_BYTES = 4
_SIGNATURE_BYTES = 64
_MAX_PAYLOAD = FRAME_BYTES - _HEADER_BYTES - _SIGNATURE_BYTES


def _payload(report: SignedRecoveryReport) -> bytes:
    return json.dumps({
        "observation": asdict(report.observation),
        "not_before": report.not_before,
        "expires_at": report.expires_at,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def encode_recovery_frame(report: SignedRecoveryReport) -> bytes:
    """Canonical JSON, detached signature and zero padding in one fixed frame."""
    if type(report) is not SignedRecoveryReport:
        raise ValueError("Invalid recovery report.")
    payload = _payload(report)
    if not 1 <= len(payload) <= _MAX_PAYLOAD:
        raise ValueError("Recovery payload exceeds frame.")
    frame = len(payload).to_bytes(_HEADER_BYTES, "big") + payload + report.signature
    return frame.ljust(FRAME_BYTES, b"\x00")


def _parse_report(payload: bytes, signature: bytes) -> SignedRecoveryReport:
    data = json.loads(payload.decode("ascii"))
    if type(data) is not dict or type(data.get("observation")) is not dict:
        raise ValueError("Invalid recovery payload.")
    observation = dict(data["observation"])
    observation["previous"] = WriterEpoch(**observation["previous"])
    observation["proposed"] = WriterEpoch(**observation["proposed"])
    report = SignedRecoveryReport(
        RecoveryObservation(**observation), data["not_before"], data["expires_at"], signature,
    )
    if _payload(report) != payload:
        raise ValueError("Noncanonical recovery payload.")
    return report


def decode_recovery_frame(frame: bytes) -> SignedRecoveryReport:
    """Reject malformed, noncanonical, oversized or truncated reports."""
    if type(frame) is not bytes or len(frame) != FRAME_BYTES:
        raise ValueError("Invalid recovery frame size.")
    size = int.from_bytes(frame[:_HEADER_BYTES], "big")
    if not 1 <= size <= _MAX_PAYLOAD:
        raise ValueError("Invalid recovery payload size.")
    end = _HEADER_BYTES + size
    signature_end = end + _SIGNATURE_BYTES
    if any(frame[signature_end:]):
        raise ValueError("Invalid recovery frame padding.")
    try:
        return _parse_report(frame[_HEADER_BYTES:end], frame[end:signature_end])
    except (TypeError, ValueError, KeyError, RecursionError) as exc:
        raise ValueError("Invalid recovery payload.") from exc


class TlsRecoveryTransport:
    """One challenge, one bounded report, verified TLS 1.3 server identity.

    Endpoint and CA provisioning remain trusted deployment responsibilities.
    Decoding alone does not authenticate the report or authorize recovery.
    Use with the independently pinned SignedRecoveryVerifier.
    """

    def __init__(self, endpoint: TimeEndpoint) -> None:
        self._exchange = TlsChallengeTransport(endpoint, response_bytes=FRAME_BYTES)

    def __call__(self, challenge: bytes) -> SignedRecoveryReport:
        return decode_recovery_frame(self._exchange(challenge))
