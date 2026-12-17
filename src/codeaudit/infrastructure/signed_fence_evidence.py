"""Challenge-bound physical fence reports; authentication, not enforcement."""
from collections.abc import Callable
from dataclasses import asdict, dataclass
import json
import secrets

from ..application.failover_evidence import FailoverAssessment
from ..application.fence_evidence import assess_fence_evidence
from ..domain.fence_evidence import FenceObservation, FencePlan
from ..domain.trusted_time import TrustedClock

_DOMAIN = b"codeaudit:fence-evidence:v1\x00"


@dataclass(frozen=True)
class SignedFenceEvidence:
    """Detached Ed25519 signature over the complete fence observation."""

    observation: FenceObservation
    signature: bytes

    def __post_init__(self) -> None:
        if type(self.observation) is not FenceObservation:
            raise ValueError("Invalid fence observation.")
        if type(self.signature) is not bytes or len(self.signature) != 64:
            raise ValueError("Invalid fence signature.")


def fence_evidence_message(
    report: SignedFenceEvidence, *, role: str, challenge: bytes,
) -> bytes:
    """Bind exact records, resource, hold, controls, validity, role and challenge."""
    if (type(report) is not SignedFenceEvidence or type(role) is not str
            or role not in ("controller", "witness")
            or type(challenge) is not bytes or len(challenge) != 32):
        raise ValueError("Invalid fence evidence message.")
    payload = json.dumps(
        {"role": role, "observation": asdict(report.observation)},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    return _DOMAIN + challenge + len(payload).to_bytes(4, "big") + payload


def _valid_key(key: object) -> bool:
    return type(key) is bytes and len(key) == 32


class SignedFenceVerifier:
    """Authenticate dual fresh reports and apply the evidence-only policy.

    Trusted deployment must independently provision current plans, resource
    identities, unique holds, keys, bounded exchanges and guarded time.
    Signers must collect fresh independent out-of-band observations after
    receiving each challenge. Signature verification cannot establish the
    truth of reports, physical independence or continued fence enforcement.
    No infrastructure command, release, or authorization is performed.
    """

    def __init__(
        self, *, controller_key: bytes, witness_key: bytes, clock: TrustedClock,
        controller: Callable[[bytes], SignedFenceEvidence],
        witness: Callable[[bytes], SignedFenceEvidence],
    ) -> None:
        if (not _valid_key(controller_key) or not _valid_key(witness_key)
                or controller_key == witness_key or controller is witness):
            raise ValueError("Independent fence signers required.")
        self._controller_key = controller_key
        self._witness_key = witness_key
        self._clock = clock
        self._controller = controller
        self._witness = witness

    def assess(self, expected: FencePlan) -> FailoverAssessment:
        if type(expected) is not FencePlan:
            return FailoverAssessment(False, "fence-plan-unverified")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            controller_key = Ed25519PublicKey.from_public_bytes(self._controller_key)
            witness_key = Ed25519PublicKey.from_public_bytes(self._witness_key)
            challenge = secrets.token_bytes(32)
            controller = self._controller(challenge)
            message = fence_evidence_message(controller, role="controller", challenge=challenge)
            controller_key.verify(controller.signature, message)
            witness = self._witness(challenge)
            message = fence_evidence_message(witness, role="witness", challenge=challenge)
            witness_key.verify(witness.signature, message)
            return assess_fence_evidence(
                expected, window=self._clock.read(),
                controller=controller.observation, witness=witness.observation,
            )
        except Exception:
            return FailoverAssessment(False, "fence-signature-unverified")
