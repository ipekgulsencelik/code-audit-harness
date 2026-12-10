import unittest

from codeaudit.domain.models import Report, Severity
from tests.harness_helpers import analyze
from codeaudit.presentation.sarif import to_sarif


class SarifTest(unittest.TestCase):
    def test_result(self):
        findings = tuple(analyze("eval(x)", "a b.py"))
        report = Report(findings, (), 1, Severity.HIGH)
        sarif = to_sarif(report)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertTrue(run["invocations"][0]["executionSuccessful"])
        result = run["results"][0]
        self.assertEqual(result["ruleId"], "SEC001")
        self.assertEqual(result["level"], "error")
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "a%20b.py")

    def test_incomplete(self):
        report = Report((), ("scan failed",), 0, Severity.HIGH)
        run = to_sarif(report)["runs"][0]
        self.assertFalse(run["invocations"][0]["executionSuccessful"])
        self.assertEqual(run["invocations"][0]["exitCode"], 2)
        self.assertEqual(run["properties"]["status"], "incomplete")
