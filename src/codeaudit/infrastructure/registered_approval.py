"""Check a manifest against deployment-supplied trust policy before matching."""
import hashlib

from ..application.run_approval import ApprovalAssessment
from ..domain.approval_replay import ApprovalClaimAssessment, ReplayClaimStatus, ReplayLedger
from ..domain.approval_trust import ApprovalTrustStore
from ..domain.isolated_bundle import TargetBundle, TestSuiteBundle
from ..domain.isolated_tests import IsolatedTestRequest
from .run_approval_manifest import MAX_MANIFEST_BYTES, assess_pinned_approval


def assess_registered_approval(
    raw: bytes, *, store: ApprovalTrustStore, now: int,
    candidate: IsolatedTestRequest, target: TargetBundle, suite: TestSuiteBundle,
) -> ApprovalAssessment:
    """The store and clock must originate outside the candidate trust boundary."""
    if type(store) is not ApprovalTrustStore:
        return ApprovalAssessment(False, "approval-store-unverified")
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_MANIFEST_BYTES:
        return ApprovalAssessment(False, "approval-manifest-unverified")
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    if not store.permits(digest, now=now):
        return ApprovalAssessment(False, "approval-pin-not-active")
    return assess_pinned_approval(raw, trusted_digest=digest, candidate=candidate,
                                  target=target, suite=suite)

def claim_registered_approval(
    raw: bytes, *, store: ApprovalTrustStore, now: int, candidate: IsolatedTestRequest,
    target: TargetBundle, suite: TestSuiteBundle, ledger: ReplayLedger,
) -> ApprovalClaimAssessment:
    """Only a fully matched approval may consume its exact manifest digest."""
    assessment = assess_registered_approval(raw, store=store, now=now, candidate=candidate,
                                            target=target, suite=suite)
    if not assessment.approval_matched:
        return ApprovalClaimAssessment(ReplayClaimStatus.APPROVAL_UNMATCHED)
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    try:
        status = ledger.claim(digest, now=now)
    except Exception:
        return ApprovalClaimAssessment(ReplayClaimStatus.UNAVAILABLE)
    if status is ReplayClaimStatus.RECORDED or status is ReplayClaimStatus.ALREADY_CLAIMED:
        return ApprovalClaimAssessment(status)
    return ApprovalClaimAssessment(ReplayClaimStatus.UNAVAILABLE)
