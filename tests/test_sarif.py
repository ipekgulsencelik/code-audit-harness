import unittest

from codeaudit.domain.models import Finding, Report, Severity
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


    def test_unknown_rule_descriptor_uses_first_finding_in_report_order(self):
        first = Finding("EXTERNAL", Severity.LOW, "a.py", 1, "first", "first help")
        second = Finding("EXTERNAL", Severity.HIGH, "b.py", 2, "second", "second help")
        run = to_sarif(Report((first, second), (), 2, Severity.HIGH))["runs"][0]
        descriptors = [rule for rule in run["tool"]["driver"]["rules"] if rule["id"] == "EXTERNAL"]
        self.assertEqual(descriptors, [{"id": "EXTERNAL", "shortDescription": {"text": "first"},
                                        "help": {"text": "first help"}}])
        self.assertEqual([result["level"] for result in run["results"]], ["note", "error"])
        self.assertEqual([result["message"]["text"] for result in run["results"]], ["first", "second"])
        self.assertEqual([result["properties"] for result in run["results"]],
                         [{"severity": "low"}, {"severity": "high"}])

    def test_measured_help_location_and_uri_encoding(self):
        base = analyze("eval(x)", "a.py")[0]
        measured = Finding(base.rule, base.severity, "dir/ü #%.py", 7, base.message, "measured help")
        global_finding = Finding("QA001", Severity.HIGH, ".", 1, "global finding", "review")
        run = to_sarif(Report((measured, global_finding), (), 1, Severity.HIGH))["runs"][0]
        result = run["results"][0]
        self.assertEqual(result["properties"], {"severity": "high", "remediation": "measured help"})
        self.assertEqual(result["locations"][0]["physicalLocation"],
                         {"artifactLocation": {"uri": "dir/%C3%BC%20%23%25.py"},
                          "region": {"startLine": 7}})
        self.assertNotIn("locations", run["results"][1])

    def test_blocking_incomplete_report_preserves_invocation_and_run_metadata(self):
        finding = Finding("EXT", Severity.CRITICAL, "a.py", 1, "issue", "fix")
        report = Report((finding,), ("reader failed",), 1, Severity.HIGH,
                        scope="git-diff", base_commit="base", head_commit="head",
                        engine_status=(("builtin", "incomplete"), ("mypy", "completed")),
                        graph_policy_sha256="a" * 64, graph_policy_pin_verified=False)
        run = to_sarif(report)["runs"][0]
        self.assertEqual(run["invocations"], [{"executionSuccessful": False, "exitCode": 1,
                                               "toolExecutionNotifications": [
                                                   {"level": "error", "message": {"text": "reader failed"}}]}])
        self.assertEqual(run["properties"],
                         {"scope": "git-diff", "riskScore": 70,
                          "engineStatus": {"builtin": "incomplete", "mypy": "completed"},
                          "filesScanned": 1, "status": "fail", "baseCommit": "base", "headCommit": "head",
                          "graphPolicySha256": "a" * 64, "graphPolicyPinVerified": False})
        no_metadata = to_sarif(Report((), (), 1, Severity.HIGH))["runs"][0]["properties"]
        self.assertTrue({"baseCommit", "headCommit", "graphPolicySha256", "graphPolicyPinVerified"}
                        .isdisjoint(no_metadata))
