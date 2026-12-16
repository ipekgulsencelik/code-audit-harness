"""Independent challenge-bound WAL reports; evidence only."""
from collections.abc import Callable
from dataclasses import asdict, dataclass
import json
import secrets

from ..application.failover_evidence import FailoverAssessment
from ..application.wal_continuity import assess_wal_continuity
from ..domain.trust_anchor import MAX_TIME
from ..domain.trusted_time import TrustedClock, TrustedTimeWindow
from ..domain.wal_continuity import WalCheckpoint, WalRecoveryObservation
from ..domain.wal_history import matches_pinned_direct_fork
from ..domain.writer_epoch import WriterEpochRecord, valid_digest

_DOMAIN = b"codeaudit:wal-evidence:v1\x00"


@dataclass(frozen=True)
class SignedWalReport:
    observation: WalRecoveryObservation
    history_pin: str
    not_before: int
    expires_at: int
    signature: bytes

    def __post_init__(self) -> None:
        if type(self.observation) is not WalRecoveryObservation or not valid_digest(self.history_pin):
            raise ValueError("Invalid WAL report.")
        if (type(self.not_before) is not int or type(self.expires_at) is not int
                or not 0 <= self.not_before < self.expires_at <= MAX_TIME
                or self.expires_at - self.not_before > 60):
            raise ValueError("Invalid WAL report validity.")
        if type(self.signature) is not bytes or len(self.signature) != 64:
            raise ValueError("Invalid WAL signature.")


def wal_signature_message(report: SignedWalReport, *, role: str, challenge: bytes) -> bytes:
    """Bind complete observation, exact history digest, role and fresh challenge."""
    if (type(report) is not SignedWalReport or type(role) is not str
            or role not in ("controller", "witness")
            or type(challenge) is not bytes or len(challenge) != 32):
        raise ValueError("Invalid WAL signature message.")
    payload = json.dumps({
        "role": role, "observation": asdict(report.observation),
        "history_pin": report.history_pin, "not_before": report.not_before,
        "expires_at": report.expires_at,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return _DOMAIN + challenge + len(payload).to_bytes(4, "big") + payload


def _verify(report: SignedWalReport, *, role: str, challenge: bytes, key: bytes) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    Ed25519PublicKey.from_public_bytes(key).verify(
        report.signature, wal_signature_message(report, role=role, challenge=challenge),
    )


def _valid_key(key: object) -> bool:
    return type(key) is bytes and len(key) == 32


class SignedWalVerifier:
    """Compare independently signed reports and local history against trusted records.

    Keys, clock and bounded exchanges must be provisioned independently.
    Signers must gather fresh independent evidence, not echo caller data.
    Distinct keys alone do not prove physical independence or report truth.
    No transport, fencing, durability guarantee or authorization is supplied.
    """

    def __init__(
        self, *, controller_key: bytes, witness_key: bytes, clock: TrustedClock,
        controller: Callable[[bytes], SignedWalReport],
        witness: Callable[[bytes], SignedWalReport],
    ) -> None:
        if (not _valid_key(controller_key) or not _valid_key(witness_key)
                or controller_key == witness_key or controller is witness):
            raise ValueError("Independent WAL signers required.")
        self._controller_key = controller_key
        self._witness_key = witness_key
        self._clock = clock
        self._controller = controller
        self._witness = witness

    def assess(
        self, previous: WriterEpochRecord, proposed: WriterEpochRecord, *,
        before: WalCheckpoint, after: WalCheckpoint, history: bytes,
    ) -> FailoverAssessment:
        """Deny missing, stale, inconsistent or unbound signed evidence."""
        try:
            challenge = secrets.token_bytes(32)
            controller = self._controller(challenge)
            witness = self._witness(challenge)
            _verify(controller, role="controller", challenge=challenge, key=self._controller_key)
            _verify(witness, role="witness", challenge=challenge, key=self._witness_key)
            if (controller.observation != witness.observation
                    or controller.history_pin != witness.history_pin):
                return FailoverAssessment(False, "wal-signed-reports-disagree")
            observation = controller.observation
            result = assess_wal_continuity(
                previous, proposed, before=before, after=after, observation=observation,
            )
            if not result.evidence_matched:
                return result
            if not matches_pinned_direct_fork(
                history, pin=controller.history_pin, parent=observation.parent_timeline,
                child=observation.child_timeline, fork_lsn=observation.fork_lsn,
            ):
                return FailoverAssessment(False, "wal-signed-history-mismatch")
            window = self._clock.read()
            if type(window) is not TrustedTimeWindow or not all(
                window.within(not_before=report.not_before, expires_at=report.expires_at)
                for report in (controller, witness)
            ):
                return FailoverAssessment(False, "wal-signed-time-unverified")
            return FailoverAssessment(True, "wal-signed-evidence-only")
        except Exception:
            return FailoverAssessment(False, "wal-signature-unverified")
