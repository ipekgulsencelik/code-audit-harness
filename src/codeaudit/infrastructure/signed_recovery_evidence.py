"""Challenge-bound Ed25519 recovery reports; evidence, never authority."""
from collections.abc import Callable
from dataclasses import asdict, dataclass
import json
import secrets

from ..application.failover_evidence import FailoverAssessment, assess_failover_evidence
from ..domain.trust_anchor import MAX_TIME
from ..domain.trusted_time import TrustedClock, TrustedTimeWindow
from ..domain.writer_epoch import RecoveryObservation, WriterEpochRecord

_MAX_VALIDITY = 60
_DOMAIN = b"codeaudit:recovery-evidence:v1\x00"


@dataclass(frozen=True)
class SignedRecoveryReport:
    observation: RecoveryObservation
    not_before: int
    expires_at: int
    signature: bytes

    def __post_init__(self) -> None:
        if type(self.observation) is not RecoveryObservation:
            raise ValueError("Invalid recovery observation.")
        if (type(self.not_before) is not int or type(self.expires_at) is not int
                or not 0 <= self.not_before < self.expires_at <= MAX_TIME
                or self.expires_at - self.not_before > _MAX_VALIDITY):
            raise ValueError("Invalid recovery report validity.")
        if type(self.signature) is not bytes or len(self.signature) != 64:
            raise ValueError("Invalid recovery signature shape.")


def recovery_signature_message(
    report: SignedRecoveryReport, *, role: str, challenge: bytes,
    previous: WriterEpochRecord,
) -> bytes:
    """Canonical ASCII payload with domain, role and fixed-size challenge."""
    if role not in ("controller", "witness") or type(challenge) is not bytes or len(challenge) != 32:
        raise ValueError("Invalid recovery challenge.")
    if type(report) is not SignedRecoveryReport or type(previous) is not WriterEpochRecord:
        raise ValueError("Invalid recovery message.")
    payload = json.dumps({
        "role": role, "previous_checkpoint": previous.checkpoint,
        "observation": asdict(report.observation),
        "not_before": report.not_before, "expires_at": report.expires_at,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return _DOMAIN + challenge + len(payload).to_bytes(4, "big") + payload


def _verify(
    report: SignedRecoveryReport, *, role: str, challenge: bytes,
    previous: WriterEpochRecord, key: bytes,
) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    Ed25519PublicKey.from_public_bytes(key).verify(
        report.signature, recovery_signature_message(
            report, role=role, challenge=challenge, previous=previous,
        ),
    )


def _valid_key(key: object) -> bool:
    return type(key) is bytes and len(key) == 32


class SignedRecoveryVerifier:
    """Use independent pinned keys and a new challenge for each assessment.

    Exchanges are trusted bounded transport adapters. Their signers must
    obtain actual independent observations after receiving the challenge.
    The clock must be independently authenticated and guarded. This class
    does not interrupt a blocked exchange, prove report truth, enforce a
    physical fence, persist freshness across restart or grant admission.
    """

    def __init__(
        self, *, controller_key: bytes, witness_key: bytes, clock: TrustedClock,
        controller: Callable[[bytes], SignedRecoveryReport],
        witness: Callable[[bytes], SignedRecoveryReport],
    ) -> None:
        if (not _valid_key(controller_key) or not _valid_key(witness_key)
                or controller_key == witness_key or controller is witness):
            raise ValueError("Independent recovery signers required.")
        self._controller_key = controller_key
        self._witness_key = witness_key
        self._clock = clock
        self._controller = controller
        self._witness = witness

    def assess(
        self, previous: WriterEpochRecord, proposed: WriterEpochRecord,
    ) -> FailoverAssessment:
        if type(previous) is not WriterEpochRecord or type(proposed) is not WriterEpochRecord:
            return FailoverAssessment(False, "recovery-record-unverified")
        try:
            challenge = secrets.token_bytes(32)
            controller = self._controller(challenge)
            witness = self._witness(challenge)
            _verify(controller, role="controller", challenge=challenge,
                    previous=previous, key=self._controller_key)
            _verify(witness, role="witness", challenge=challenge,
                    previous=previous, key=self._witness_key)
            window = self._clock.read()
            if not self._current(window, controller, witness):
                return FailoverAssessment(False, "recovery-report-time-unverified")
            return assess_failover_evidence(
                previous.topology, proposed.topology, checkpoint=proposed.checkpoint,
                controller=controller.observation, witness=witness.observation,
            )
        except Exception:
            return FailoverAssessment(False, "recovery-signature-unverified")

    @staticmethod
    def _current(
        window: TrustedTimeWindow | None, controller: SignedRecoveryReport,
        witness: SignedRecoveryReport,
    ) -> bool:
        return type(window) is TrustedTimeWindow and all(
            window.within(not_before=report.not_before, expires_at=report.expires_at)
            for report in (controller, witness)
        )
