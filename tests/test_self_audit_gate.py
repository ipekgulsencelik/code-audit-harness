"""Regression tests for the repository self-audit evidence gate."""
import unittest
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.presentation.sarif import to_sarif
from scripts.check_self_audit import validate


class SelfAuditGateTest(unittest.TestCase):
    def document(self, findings=(), errors=(), statuses=None):
        if statuses is None:
            statuses = (("builtin", "completed"), ("module-graph", "completed"))
        return to_sarif(Report(findings, errors, 1, Severity.HIGH,
                               scope="python-snapshot", engine_status=statuses))

    def test_clean_evidence(self):
        validate(self.document())

    def test_additional_engine_must_complete(self):
        document = self.document()
        statuses = document["runs"][0]["properties"]["engineStatus"]
        statuses["ruff"] = "completed"
        validate(document)
        statuses["ruff"] = "incomplete"
        with self.assertRaisesRegex(ValueError, "Incomplete engine evidence"):
            validate(document)

    def test_invocation_notifications_block_success(self):
        document = self.document()
        invocation = document["runs"][0]["invocations"][0]
        invocation["toolExecutionNotifications"] = [{"message": {"text": "Partial scan"}}]
        with self.assertRaisesRegex(ValueError, "Incomplete invocation evidence"):
            validate(document)

    def test_error_level_blocks_otherwise_allowed_finding(self):
        finding = Finding("DES001", Severity.MEDIUM, "a.py", 1, "complexity", "review")
        document = self.document((finding,))
        validate(document)
        document["runs"][0]["results"][0]["level"] = "error"
        with self.assertRaisesRegex(ValueError, "Blocking architecture or security finding"):
            validate(document)

    def test_missing_graph(self):
        with self.assertRaises(ValueError):
            validate(self.document(statuses=(("builtin", "completed"),)))

    def test_cycle_blocks_even_at_medium(self):
        finding = Finding("ARC003", Severity.MEDIUM, "a.py", 1, "cycle", "review")
        with self.assertRaises(ValueError):
            validate(self.document((finding,)))

    def test_incomplete_invocation(self):
        document = self.document()
        document["runs"][0]["invocations"][0]["executionSuccessful"] = False
        with self.assertRaises(ValueError):
            validate(document)

    def test_high_finding_despite_pass_status(self):
        finding = Finding("SEC001", Severity.HIGH, "a.py", 1, "issue", "review")
        document = self.document((finding,))
        document["runs"][0]["properties"]["status"] = "pass"
        document["runs"][0]["invocations"][0]["exitCode"] = 0
        with self.assertRaises(ValueError):
            validate(document)
