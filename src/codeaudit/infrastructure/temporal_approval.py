"""Temporal content verification; never authorizes candidate execution."""
import hashlib

from ..application.run_approval import ApprovalAssessment
from ..domain.approval_trust import ApprovalTrustStore
from ..domain.isolated_bundle import TargetBundle, TestSuiteBundle
from ..domain.isolated_tests import IsolatedTestRequest
from ..domain.trusted_signer import TrustedSignerRegistry
from ..domain.trusted_time import TrustedClock, TrustedTimeWindow
from .run_approval_manifest import MAX_MANIFEST_BYTES
from .signed_approval import assess_signed_approval


def assess_temporal_approval(
    raw: bytes, *, signer_id: str, signature: bytes,
    signers: TrustedSignerRegistry, store: ApprovalTrustStore,
    clock: TrustedClock, candidate: IsolatedTestRequest,
    target: TargetBundle, suite: TestSuiteBundle,
) -> ApprovalAssessment:
    """Require signer and pin validity throughout the observed interval.

    Registries must come from the same independently verified current
    snapshot. A trusted clock supplies fresh uncertainty bounds. Checking
    both endpoints suffices for these immutable, single-interval records.
    This does not reserve a manifest or prevent subsequent trust rotation.
    """
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_MANIFEST_BYTES:
        return ApprovalAssessment(False, "approval-manifest-unverified")
    if type(signers) is not TrustedSignerRegistry or type(store) is not ApprovalTrustStore:
        return ApprovalAssessment(False, "trust-registry-unverified")
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    try:
        start = clock.read()
        if type(start) is not TrustedTimeWindow:
            return ApprovalAssessment(False, "trusted-time-unavailable")
        key = signers.active_key(signer_id, now=start.earliest)
        if key is None or signers.active_key(signer_id, now=start.latest) != key:
            return ApprovalAssessment(False, "signer-not-active-through-window")
        if not all(store.permits(digest, now=now) for now in (start.earliest, start.latest)):
            return ApprovalAssessment(False, "approval-pin-not-active-through-window")
        result = assess_signed_approval(
            raw, signer_id=signer_id, signature=signature, signers=signers,
            store=store, now=start.earliest, candidate=candidate, target=target, suite=suite,
        )
        if not result.approval_matched:
            return result
        finish = clock.read()
        if (type(finish) is not TrustedTimeWindow
                or finish.earliest < start.earliest or finish.latest < start.latest):
            return ApprovalAssessment(False, "trusted-time-unavailable-or-regressed")
        if signers.active_key(signer_id, now=finish.latest) != key:
            return ApprovalAssessment(False, "signer-expired-during-verification")
        if not store.permits(digest, now=finish.latest):
            return ApprovalAssessment(False, "approval-pin-expired-during-verification")
        return result
    except Exception:
        return ApprovalAssessment(False, "temporal-approval-unverified")
