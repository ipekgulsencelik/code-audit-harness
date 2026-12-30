"""Non-executing test evidence contract; no Docker or target execution."""
from dataclasses import replace
from typing import Any
import unittest

from codeaudit.application.isolated_test_evidence import assess_test_evidence
from codeaudit.domain.isolated_tests import (
    ExecutionOutcome, IsolatedTestEvidence, IsolatedTestRequest, MAX_TEST_CASES,
    ReportedTestStatus, TestEvidenceAssessment,
)
from codeaudit.domain.sandbox import SandboxPolicy

IMAGE = "docker.io/library/python@sha256:" + "a" * 64
SNAPSHOT = "sha256:" + "b" * 64
SUITE = "sha256:" + "c" * 64


class IsolatedTestEvidenceTest(unittest.TestCase):
    def request(self) -> IsolatedTestRequest:
        return IsolatedTestRequest(SandboxPolicy(IMAGE), SNAPSHOT, SUITE, 3)

    def evidence(self) -> IsolatedTestEvidence:
        return IsolatedTestEvidence(
            request=self.request(), outcome=ExecutionOutcome.COMPLETED,
            exit_code=0, passed=3, failed=0, errors=0, skipped=0,
            execution_performed=True, configuration_verified=True,
            deadline_verified=True, output_bounded=True, cleanup_verified=True,
        )

    def test_request_rejects_noncanonical_digests(self):
        values: tuple[Any, ...] = ("", "sha256:" + "A" * 64, "../source", "sha256:" + "a" * 65, None)
        for value in values:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    IsolatedTestRequest(SandboxPolicy(IMAGE), value, SUITE, 3)
                with self.assertRaises(ValueError):
                    IsolatedTestRequest(SandboxPolicy(IMAGE), SNAPSHOT, value, 3)

    def test_request_rejects_invalid_inventory(self):
        values: tuple[Any, ...] = (0, -1, True, 1.0, MAX_TEST_CASES + 1, None)
        for value in values:
            with self.subTest(value=value), self.assertRaises(ValueError):
                IsolatedTestRequest(SandboxPolicy(IMAGE), SNAPSHOT, SUITE, value)

    def test_request_rejects_nonpolicy(self):
        value: Any = {}
        with self.assertRaises(ValueError):
            IsolatedTestRequest(value, SNAPSHOT, SUITE, 3)

    def test_consistent_pass_is_not_runtime_authorization(self):
        result = assess_test_evidence(self.request(), self.evidence())
        self.assertIs(result.status, ReportedTestStatus.REPORTED_PASS)
        self.assertFalse(result.runtime_verified)
        self.assertFalse(result.quality_gate_passed)

    def test_assessment_cannot_initialize_authorization_flags(self):
        assessment = TestEvidenceAssessment(ReportedTestStatus.REPORTED_PASS, "fixture")
        # A valid replacement must work; forbidden init=False fields must not.
        updated = replace(assessment, reason="updated")
        self.assertEqual(updated.reason, "updated")
        for key in ("runtime_verified", "quality_gate_passed"):
            changes: dict[str, Any] = {key: True}
            # Python 3.11/3.12 raise ValueError, 3.13 raises TypeError.
            with self.subTest(key=key), self.assertRaises((ValueError, TypeError)):
                replace(assessment, **changes)
        self.assertFalse(assessment.runtime_verified)
        self.assertFalse(assessment.quality_gate_passed)
        self.assertFalse(updated.runtime_verified)
        self.assertFalse(updated.quality_gate_passed)

    def test_test_failure_or_error_is_distinct_from_incomplete(self):
        for failed, errors in ((1, 0), (0, 1), (1, 1)):
            with self.subTest(failed=failed, errors=errors):
                row = replace(self.evidence(), passed=3 - failed - errors,
                              failed=failed, errors=errors, exit_code=1)
                result = assess_test_evidence(self.request(), row)
                self.assertIs(result.status, ReportedTestStatus.REPORTED_FAIL)
                self.assertFalse(result.quality_gate_passed)

    def test_timeout_oom_or_unavailable_is_incomplete(self):
        for outcome in (ExecutionOutcome.TIMEOUT, ExecutionOutcome.OOM, ExecutionOutcome.UNAVAILABLE):
            with self.subTest(outcome=outcome):
                row = replace(self.evidence(), outcome=outcome)
                self.assertIs(assess_test_evidence(self.request(), row).status,
                              ReportedTestStatus.INCOMPLETE)

    def test_report_binding_includes_policy_and_both_digests(self):
        requests = (
            replace(self.request(), snapshot_digest="sha256:" + "d" * 64),
            replace(self.request(), suite_digest="sha256:" + "d" * 64),
            replace(self.request(), expected_cases=4),
            replace(self.request(), policy=SandboxPolicy(IMAGE, memory_mib=128)),
        )
        for request in requests:
            with self.subTest(request=request):
                self.assertEqual(assess_test_evidence(request, self.evidence()).reason, "request-mismatch")

    def test_every_safety_flag_requires_exact_true(self):
        values: tuple[Any, ...] = (False, 1, "true", None)
        for key in ("execution_performed", "configuration_verified", "deadline_verified",
                    "output_bounded", "cleanup_verified"):
            for value in values:
                with self.subTest(key=key, value=value):
                    row = replace(self.evidence(), **{key: value})
                    self.assertEqual(assess_test_evidence(self.request(), row).reason,
                                     "safety-evidence-incomplete")

    def test_counts_cannot_be_missing_extra_negative_or_boolean(self):
        values: tuple[Any, ...] = (0, 2, 4, -1, True, 3.0, None, MAX_TEST_CASES + 1)
        for value in values:
            with self.subTest(value=value):
                row = replace(self.evidence(), passed=value)
                self.assertEqual(assess_test_evidence(self.request(), row).reason,
                                 "case-inventory-mismatch")

    def test_skips_never_pass(self):
        row = replace(self.evidence(), passed=2, skipped=1)
        self.assertEqual(assess_test_evidence(self.request(), row).reason, "skipped-cases")

    def test_exit_code_must_match_case_outcomes(self):
        values: tuple[Any, ...] = (1, 137, False, "0", None)
        for value in values:
            with self.subTest(value=value):
                row = replace(self.evidence(), exit_code=value)
                self.assertEqual(assess_test_evidence(self.request(), row).reason, "exit-code-mismatch")
        row = replace(self.evidence(), passed=2, failed=1, exit_code=0)
        self.assertEqual(assess_test_evidence(self.request(), row).reason, "exit-code-mismatch")

    def test_safety_checks_precede_case_and_exit_checks(self):
        row = replace(self.evidence(), cleanup_verified=False, passed=0, exit_code=1)
        self.assertEqual(assess_test_evidence(self.request(), row).reason, "safety-evidence-incomplete")

    def test_inventory_and_skips_precede_failure_verdict(self):
        row = replace(self.evidence(), passed=0, skipped=1, failed=1, exit_code=0)
        self.assertEqual(assess_test_evidence(self.request(), row).reason, "case-inventory-mismatch")
        complete = replace(row, passed=1)
        self.assertEqual(assess_test_evidence(self.request(), complete).reason, "skipped-cases")

    def test_boolean_exit_code_cannot_confirm_failure(self):
        row = replace(self.evidence(), passed=2, errors=1, exit_code=True)
        self.assertEqual(assess_test_evidence(self.request(), row).reason, "exit-code-mismatch")

    def test_untyped_report_rejected(self):
        values: tuple[object, ...] = (None, {}, True, "reported-pass")
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(assess_test_evidence(self.request(), value).reason, "invalid-evidence")
