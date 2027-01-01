"""CLI sidecar behavior and safe rendering of untrusted report fields."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from codeaudit.cli import main
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.presentation.html_report import render_html


class HtmlReportTest(unittest.TestCase):
    def run_cli(self, report: Report, *args: str, error: str | None = None,
                fmt: str = "json") -> tuple[int, str, str]:
        service = Mock(engine_names=())
        service.execute.return_value = report
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["--format", fmt, *args], service=service)
        service.execute.assert_called_once()
        if fmt == "json":
            expected = report.to_dict()
            if error:
                expected["errors"].append(error)
                expected["status"] = "fail" if report.exit_code == 1 else "incomplete"
            self.assertEqual(json.loads(stdout.getvalue()), expected)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_automatic_reports_keep_prior_runs(self) -> None:
        with TemporaryDirectory() as tmp, patch.dict(os.environ, CODEAUDIT_HTML_DIR=tmp):
            for errors in ((), ("input missing",)):
                report = Report((), errors, 0, Severity.HIGH)
                code, _, message = self.run_cli(report)
                self.assertEqual(code, report.exit_code)
                self.assertIn("HTML report", message)
            pages = [p.read_text(encoding="utf-8") for p in Path(tmp).glob("*.html")]
            self.assertEqual(len(pages), 2)
            self.assertTrue(any("<h1>INCOMPLETE" in page for page in pages))
            self.assertTrue(any("<h1>PASS" in page for page in pages))

    def test_explicit_path_wins_and_existing_files_are_preserved(self) -> None:
        with TemporaryDirectory() as tmp, patch.dict(os.environ, CODEAUDIT_HTML_DIR=tmp):
            target = Path(tmp) / "audit.html"
            args = ("--html-report", str(target))
            report = Report((), (), 3, Severity.HIGH)
            self.assertEqual(self.run_cli(report, *args)[0], 0)
            before = target.read_bytes()
            self.assertEqual(self.run_cli(Report((), (), 4, Severity.HIGH), *args, error="Cannot save HTML report")[0], 2)
            self.assertEqual(target.read_bytes(), before)
            self.assertEqual(list(Path(tmp).iterdir()), [target])

    def test_blocking_findings_and_errors(self) -> None:
        value = '<script>alert("x")</script>&' + chr(0x202E) + chr(0xDCFF)
        item = Finding(value, Severity.HIGH, value, 7, value, value)
        report = Report((item,), (value,), 1, Severity.HIGH, "git", value, value, ((value, value),))
        page = render_html(report)
        self.assertIn("<h1>FAIL", page)
        self.assertIn("Incomplete evidence", page)
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn(chr(0x202E), page)
        page.encode("utf-8")
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "fail.html"
            self.assertEqual(self.run_cli(report, "--html-report", str(target))[0], 1)
            self.assertEqual(target.read_text(encoding="utf-8"), page)
            self.assertEqual(self.run_cli(report, "--html-report", str(target), error="Cannot save HTML report")[0], 1)

    def test_history_failure_prevents_requested_html_output(self) -> None:
        report = Report((), (), 1, Severity.HIGH)
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            occupied = Path(tmp) / "occupied"
            occupied.touch()
            target = Path(tmp) / "audit.html"
            code, output, message = self.run_cli(
                report, "--history-dir", str(occupied), "--html-report", str(target),
                error="Cannot save history")
            self.assertEqual(code, 2)
            self.assertIn("Cannot save history", message)
            self.assertNotIn("Cannot save HTML report", message)
            self.assertFalse(target.exists())
            self.assertEqual(json.loads(output)["errors"], ["Cannot save history"])

    def test_html_failure_preserves_already_written_history(self) -> None:
        report = Report((), (), 1, Severity.HIGH)
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            history = Path(tmp) / "history"
            target = Path(tmp) / "audit.html"
            target.write_text("existing", encoding="utf-8")
            code, _, message = self.run_cli(
                report, "--history-dir", str(history), "--html-report", str(target),
                error="Cannot save HTML report")
            self.assertEqual(code, 2)
            self.assertLess(message.index("Audit dashboard:"), message.index("Cannot save HTML report"))
            self.assertEqual(len(list(history.glob("dashboard-*.html"))), 1)
            self.assertEqual(target.read_text(encoding="utf-8"), "existing")

    def test_mutation_summary_is_present_in_both_requested_outputs(self) -> None:
        report = Report((), (), 1, Severity.HIGH)
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            root = Path(tmp)
            history = root / "history"
            target = root / "audit.html"
            summary = root / "mutation.json"
            summary.write_text(json.dumps({"version": 1, "profiles": {
                name: {"killed": 1, "survived": 0} for name in ("evidence", "budget", "verdict")
            }}), encoding="utf-8")
            code, _, message = self.run_cli(
                report, "--history-dir", str(history), "--html-report", str(target),
                "--mutation-summary", str(summary))
            self.assertEqual(code, 0)
            self.assertIn("Audit dashboard:", message)
            dashboards = list(history.glob("dashboard-*.html"))
            self.assertEqual(len(dashboards), 1)
            for page in (target, dashboards[0]):
                self.assertIn("CodeAudit mutation testing", page.read_text(encoding="utf-8"))

    def test_history_failure_matches_exit_in_all_formats(self) -> None:
        report = Report((), (), 1, Severity.HIGH)
        with TemporaryDirectory() as tmp:
            occupied = Path(tmp) / "occupied"
            occupied.touch()
            args = ("--history-dir", str(occupied))
            self.assertEqual(self.run_cli(report, *args, error="Cannot save history")[0], 2)
            code, output, _ = self.run_cli(report, *args, fmt="sarif")
            run = json.loads(output)["runs"][0]
            invocation = run["invocations"][0]
            self.assertEqual(code, 2)
            self.assertEqual(invocation["exitCode"], code)
            self.assertFalse(invocation["executionSuccessful"])
            self.assertEqual(run["properties"]["status"], "incomplete")
            self.assertNotIn(str(occupied), output)
            code, output, _ = self.run_cli(report, *args, fmt="text")
            self.assertEqual(code, 2)
            self.assertIn("INCOMPLETE |", output)
            self.assertIn("Cannot save history", output)
