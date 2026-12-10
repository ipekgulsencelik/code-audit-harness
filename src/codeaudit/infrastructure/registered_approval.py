"""Check a manifest against deployment-supplied trust policy before matching."""
import hashlib

from ..application.run_approval import ApprovalAssessment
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
