"""Pure validation of reported test evidence, with no execution or I/O."""
from ..domain.isolated_tests import (
    ExecutionOutcome, IsolatedTestEvidence, IsolatedTestRequest, MAX_TEST_CASES,
    ReportedTestStatus, TestEvidenceAssessment,
)


def _incomplete(reason: str) -> TestEvidenceAssessment:
    return TestEvidenceAssessment(ReportedTestStatus.INCOMPLETE, reason)


def _counts_valid(evidence: IsolatedTestEvidence, expected_cases: int) -> bool:
    counts = (evidence.passed, evidence.failed, evidence.errors, evidence.skipped)
    return (all(type(value) is int and 0 <= value <= MAX_TEST_CASES for value in counts)
            and sum(counts) == expected_cases)


def assess_test_evidence(request: IsolatedTestRequest,
                         evidence: object) -> TestEvidenceAssessment:
    """Check internal consistency; reported facts require independent verification.

    Timeout/OOM/infrastructure failure, incomplete counts, skipped cases,
    mismatched identity and missing safety evidence never produce a pass.
    """
    if type(request) is not IsolatedTestRequest or type(evidence) is not IsolatedTestEvidence:
        return _incomplete("invalid-evidence")
    if type(evidence.request) is not IsolatedTestRequest or evidence.request != request:
        return _incomplete("request-mismatch")
    if evidence.outcome is not ExecutionOutcome.COMPLETED:
        return _incomplete("execution-incomplete")
    controls = (evidence.execution_performed, evidence.configuration_verified,
                evidence.deadline_verified, evidence.output_bounded, evidence.cleanup_verified)
    if not all(value is True for value in controls):
        return _incomplete("safety-evidence-incomplete")
    return _assess_case_results(evidence, request.expected_cases)


def _assess_case_results(evidence: IsolatedTestEvidence, expected_cases: int) -> TestEvidenceAssessment:
    if not _counts_valid(evidence, expected_cases):
        return _incomplete("case-inventory-mismatch")
    if evidence.skipped:
        return _incomplete("skipped-cases")
    if type(evidence.exit_code) is not int:
        return _incomplete("exit-code-mismatch")
    if evidence.failed or evidence.errors:
        if evidence.exit_code != 1:
            return _incomplete("exit-code-mismatch")
        return TestEvidenceAssessment(ReportedTestStatus.REPORTED_FAIL, "test-failure")
    if evidence.exit_code != 0:
        return _incomplete("exit-code-mismatch")
    return TestEvidenceAssessment(ReportedTestStatus.REPORTED_PASS, "consistent-report")
