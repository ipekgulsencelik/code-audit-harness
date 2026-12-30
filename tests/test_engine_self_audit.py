"""Evidence inventory tests use the production SARIF serializer."""
import unittest

from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.presentation.sarif import to_sarif
from scripts.check_engine_evidence import REQUIRED, validate


class EngineSelfAuditTest(unittest.TestCase):
    def document(self, findings=(), errors=(), statuses=None):
        if statuses is None:
            statuses = tuple((name, "completed") for name in sorted(REQUIRED))
        return to_sarif(Report(findings, errors, 3, Severity.HIGH,
                               scope="python-snapshot", engine_status=statuses))

    def test_complete_clean_evidence(self):
        result = validate(self.document(), 0)
        self.assertTrue(result["quality_gate_passed"])
        self.assertEqual(result["engines"], sorted(REQUIRED))

    def test_complete_fail_evidence_preserves_findings(self):
        finding = Finding("MYPY-assignment", Severity.HIGH, "a.py", 1, "issue", "review")
        result = validate(self.document((finding,)), 1)
        self.assertFalse(result["quality_gate_passed"])
        self.assertEqual(result["audit_status"], "fail")
        self.assertEqual(result["findings_by_rule"], {"MYPY-assignment": 1})

    def test_medium_evidence_retained(self):
        finding = Finding("RUFF-F401", Severity.MEDIUM, "a.py", 1, "issue", "review")
        result = validate(self.document((finding,)), 0)
        self.assertEqual(result["findings_by_severity"], {"medium": 1})

    def test_mixed_severities_aggregate_repeated_rules(self):
        findings = tuple(Finding(rule, severity, "a.py", line, "issue", "review")
                         for line, (rule, severity) in enumerate((
                             ("RULE-B", Severity.CRITICAL), ("RULE-A", Severity.LOW),
                             ("RULE-B", Severity.CRITICAL)), 1))
        result = validate(self.document(findings), 1)
        self.assertEqual(result["findings_by_rule"], {"RULE-A": 1, "RULE-B": 2})
        self.assertEqual(result["findings_by_severity"], {"critical": 2, "low": 1})
        self.assertFalse(result["quality_gate_passed"])

    def test_boolean_exit_codes_rejected(self):
        document = self.document()
        with self.assertRaises(ValueError):
            validate(document, False)
        document["runs"][0]["invocations"][0]["exitCode"] = False
        with self.assertRaises(ValueError):
            validate(document, 0)

    def test_multiple_runs_or_invocations_rejected(self):
        document = self.document()
        document["runs"] *= 2
        with self.assertRaises(ValueError):
            validate(document, 0)
        document = self.document()
        document["runs"][0]["invocations"] *= 2
        with self.assertRaises(ValueError):
            validate(document, 0)

    def test_missing_engine_rejected(self):
        for name in sorted(REQUIRED):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate(self.document(statuses=tuple((n, "completed")
                         for n in sorted(REQUIRED - {name}))), 0)

    def test_incomplete_engine_rejected(self):
        statuses = tuple((n, "incomplete" if n == "mypy" else "completed")
                         for n in sorted(REQUIRED))
        with self.assertRaises(ValueError):
            validate(self.document(statuses=statuses), 0)

    def test_blocking_finding_cannot_mask_incomplete_execution(self):
        finding = Finding("BANDIT-B999", Severity.HIGH, "a.py", 1, "issue", "review")
        with self.assertRaises(ValueError):
            validate(self.document((finding,), ("tool failed",)), 1)

    def test_mismatched_cli_exit_rejected(self):
        with self.assertRaises(ValueError):
            validate(self.document(), 1)

    def test_inconsistent_sarif_status_rejected(self):
        document = self.document()
        document["runs"][0]["properties"]["status"] = "fail"
        with self.assertRaises(ValueError):
            validate(document, 0)

    def test_inconsistent_finding_level_rejected(self):
        finding = Finding("RUFF-F821", Severity.HIGH, "a.py", 1, "issue", "review")
        document = self.document((finding,))
        document["runs"][0]["results"][0]["level"] = "note"
        with self.assertRaises(ValueError):
            validate(document, 1)

    def test_empty_snapshot_rejected(self):
        document = self.document()
        document["runs"][0]["properties"]["filesScanned"] = 0
        with self.assertRaises(ValueError):
            validate(document, 0)
