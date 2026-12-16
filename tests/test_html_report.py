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
    def run_cli(self, report: Report, *args: str) -> tuple[int, str, str]:
        service = Mock(engine_names=())
        service.execute.return_value = report
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["--format", "json", *args], service=service)
        service.execute.assert_called_once()
        self.assertEqual(json.loads(stdout.getvalue()), report.to_dict())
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
            self.assertEqual(self.run_cli(Report((), (), 4, Severity.HIGH), *args)[0], 2)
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
            self.assertEqual(self.run_cli(report, "--html-report", str(target))[0], 1)
