"""Compare an independently approved request with a candidate and its bundles."""
from dataclasses import dataclass, field

from ..domain.isolated_bundle import TargetBundle, TestSuiteBundle
from ..domain.isolated_tests import IsolatedTestRequest
from .bundle_integrity import matches_request


@dataclass(frozen=True)
class ApprovalAssessment:
    """Content approval only; never permission to execute."""
    approval_matched: bool
    reason: str
    runtime_verified: bool = field(default=False, init=False)
    execution_authorized: bool = field(default=False, init=False)
    quality_gate_passed: bool = field(default=False, init=False)


def assess_approved_request(approved: IsolatedTestRequest, candidate: IsolatedTestRequest,
                            target: TargetBundle, suite: TestSuiteBundle) -> ApprovalAssessment:
    """The caller must establish the independent trust of the approved request."""
    if type(approved) is not IsolatedTestRequest or type(candidate) is not IsolatedTestRequest:
        return ApprovalAssessment(False, "invalid-request")
    if approved != candidate:
        return ApprovalAssessment(False, "approval-request-mismatch")
    if not matches_request(candidate, target, suite):
        return ApprovalAssessment(False, "bundle-mismatch")
    return ApprovalAssessment(True, "approved-content-matched")
