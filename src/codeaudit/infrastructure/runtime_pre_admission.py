"""Pre-admission evidence only; no executor or runtime permission."""
from dataclasses import dataclass, field
import hashlib
from pathlib import Path

from ..domain.isolated_bundle import TargetBundle, TestSuiteBundle
from ..domain.isolated_tests import IsolatedTestRequest
from ..domain.replay_authority import ReplayAuthority
from ..domain.trust_witness import TrustAnchorSource
from .guarded_clock import GuardedClock
from .replay_ledger import claim_manifest
from .run_approval_manifest import MAX_MANIFEST_BYTES
from .temporal_approval import assess_temporal_approval
from .witnessed_trust import load_temporally_witnessed_trust


@dataclass(frozen=True)
class PreAdmissionEvidence:
    """Confirmed observations, not authorization or an atomic receipt."""

    approval_matched: bool
    reservation_confirmed: bool
    local_claim_confirmed: bool
    final_recheck_passed: bool
    reason: str
    execution_authorized: bool = field(default=False, init=False)
    runtime_verified: bool = field(default=False, init=False)
    quality_gate_passed: bool = field(default=False, init=False)


def assess_runtime_pre_admission(
    raw: bytes, *, signer_id: str, signature: bytes,
    candidate: IsolatedTestRequest, target: TargetBundle, suite: TestSuiteBundle,
    snapshot_path: Path, authority: TrustAnchorSource, witness: TrustAnchorSource,
    clock: GuardedClock, replay: ReplayAuthority, database: Path,
) -> PreAdmissionEvidence:
    """Check trust before reserving and again after irreversible claims.

    All dependencies and paths are independently provisioned, never derived
    from candidate input. The clock guard must be shared across requests.
    Any ambiguous claim is denied without retry, release or compensation.
    Rechecks do not lock distributed stores or prove atomic admission.
    """
    matched = reserved = local = False
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_MANIFEST_BYTES:
        return PreAdmissionEvidence(False, False, False, False, "invalid-manifest")
    if type(clock) is not GuardedClock:
        return PreAdmissionEvidence(False, False, False, False, "unguarded-clock")
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    try:
        initial = load_temporally_witnessed_trust(
            snapshot_path, authority=authority, witness=witness, clock=clock,
        )
        _, snapshot = initial
        approval = assess_temporal_approval(
            raw, signer_id=signer_id, signature=signature,
            signers=snapshot.signers, store=snapshot.approvals, clock=clock,
            candidate=candidate, target=target, suite=suite,
        )
        if approval.approval_matched is not True:
            return PreAdmissionEvidence(False, False, False, False, approval.reason)
        matched = True
        if load_temporally_witnessed_trust(
            snapshot_path, authority=authority, witness=witness, clock=clock,
        ) != initial:
            return PreAdmissionEvidence(True, False, False, False, "trust-changed")
        # Revalidate temporal approval immediately before reservation.
        approval = assess_temporal_approval(
            raw, signer_id=signer_id, signature=signature,
            signers=snapshot.signers, store=snapshot.approvals, clock=clock,
            candidate=candidate, target=target, suite=suite,
        )
        if approval.approval_matched is not True:
            return PreAdmissionEvidence(True, False, False, False, approval.reason)
        if replay.reserve_once(digest) is not True:
            return PreAdmissionEvidence(True, False, False, False, "reservation-denied")
        reserved = True
        if claim_manifest(database, digest) is not True:
            return PreAdmissionEvidence(True, True, False, False, "local-claim-denied")
        local = True
        if load_temporally_witnessed_trust(
            snapshot_path, authority=authority, witness=witness, clock=clock,
        ) != initial:
            return PreAdmissionEvidence(True, True, True, False, "trust-changed-after-claim")
        approval = assess_temporal_approval(
            raw, signer_id=signer_id, signature=signature,
            signers=snapshot.signers, store=snapshot.approvals, clock=clock,
            candidate=candidate, target=target, suite=suite,
        )
        if approval.approval_matched is not True:
            return PreAdmissionEvidence(True, True, True, False, approval.reason)
        # Final anchor observation also checks expiry after signature verification.
        if load_temporally_witnessed_trust(
            snapshot_path, authority=authority, witness=witness, clock=clock,
        ) != initial:
            return PreAdmissionEvidence(True, True, True, False, "trust-changed-after-claim")
        # Check signer/pin expiry again after the last potentially slow read.
        now = clock.read()
        anchor, _ = initial
        if (now is None or not now.within(not_before=anchor.not_before, expires_at=anchor.expires_at)
                or snapshot.signers.active_key(signer_id, now=now.latest) is None
                or not snapshot.approvals.permits(digest, now=now.latest)):
            return PreAdmissionEvidence(True, True, True, False, "final-time-denied")
        return PreAdmissionEvidence(True, True, True, True, "pre-admission-evidence-only")
    except Exception:
        return PreAdmissionEvidence(matched, reserved, local, False, "pre-admission-unverified")
