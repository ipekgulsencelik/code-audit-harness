"""History, comparison boundaries and actual offline CLI output."""
from base64 import b64encode
import hashlib
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from codeaudit.application.audit import AuditRequest
from codeaudit.cli import main
from codeaudit.domain.history import History, Run
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.infrastructure.history import record
from codeaudit.presentation.dashboard_controls import SCRIPT
from codeaudit.presentation.html_report import render_html


class HistoryTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "app"
        self.root.mkdir()
        self.directory = Path(tmp.name) / "history"
        self.request = AuditRequest(self.root)
        self.item = Finding("SEC001", Severity.HIGH, "<script>.py", 1, "Issue", "Fix")
        self.report = Report((self.item,), (), 1, Severity.HIGH)

    def test_multiplicity_and_escaped_previous_path(self) -> None:
        first = replace(self.report, findings=(self.item, self.item, self.item))
        self.assertTrue(record(self.directory, self.request, first).reason)
        changed = replace(self.report, findings=(self.item, replace(self.item, line=2)))
        history = record(self.directory, self.request, changed)
        self.assertEqual((len(history.added), history.retained, len(history.absent)), (1, 1, 2))
        html = render_html(changed, history=history)
        self.assertEqual(html.count("<script"), 1)
        self.assertIn("<script>" + SCRIPT + "</script>", html)
        digest = b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
        self.assertIn(f"script-src 'sha256-{digest}';", html)
        self.assertNotIn("<script>.py", html)
        self.assertIn("&lt;script&gt;", html)

    def test_controls_are_dashboard_only(self) -> None:
        plain = render_html(self.report)
        self.assertNotIn("<script", plain)
        self.assertNotIn("script-src", plain)
        history = record(self.directory, self.request, self.report)
        page = render_html(self.report, history=history)
        for key in ("query", "order", "severity", "from", "through", "clear-dates", "clear-findings"):
            self.assertEqual(page.count(f'id="{key}"'), 1)
        self.assertIn(f'data-day="{history.recent[0].utc[:10]}"', page)
        self.assertIn('id="filters" hidden', page)
        self.assertNotIn('innerHTML', SCRIPT)

    def test_trends_exclude_incomplete_runs_and_keep_true_zero(self) -> None:
        recent = (
            Run(4, "2026-12-04 00:00", "PASS", 0, 0, True),
            Run(3, "2026-12-03 00:00", "FAIL", 1, 999, False),
            Run(2, "2026-12-02 00:00", "FAIL", 4, 2, True),
            Run(1, "2026-12-01 00:00", "FAIL", 2, 4, True),
        )
        page = render_html(self.report, history=History(recent, "Test history"))
        table = page.split('<table id="trends">')[1].split('</table>')[0]
        self.assertLess(table.index("#1 ·"), table.index("#4 ·"))
        self.assertEqual(table.count("N/A"), 3)
        self.assertNotIn("999", table)
        self.assertIn("width:50.0000%", table)
        self.assertIn("width:25.0000%", table)
        self.assertIn("width:0.0000%", table)
        self.assertIn(">0.50</b>", table)
        self.assertIn('id="print-view"', page)
        self.assertIn("window.print()", page)

    def test_no_complete_trend_data(self) -> None:
        partial = Run(1, "2026-12-01 00:00", "INCOMPLETE", 0, 0, False)
        page = render_html(self.report, history=History((partial,), "Incomplete"))
        self.assertEqual(page.count('class="missing"'), 2)

    def test_fail_with_errors_blocks_both_comparisons(self) -> None:
        record(self.directory, self.request, self.report)
        partial = replace(self.report, errors=("missing input",))
        history = record(self.directory, self.request, partial)
        self.assertEqual(history.recent[0].verdict, "FAIL")
        self.assertIn("incomplete", history.reason)
        clean = replace(self.report, findings=())
        following = record(self.directory, self.request, clean)
        self.assertIn("incomplete", following.reason)
        self.assertFalse(following.absent)

    def test_project_and_option_isolation(self) -> None:
        record(self.directory, self.request, self.report)
        for request in (replace(self.request, design_checks=True),
                        replace(self.request, root=self.root.parent / "other")):
            self.assertEqual(len(record(self.directory, request, self.report).recent), 1)

    def test_git_scopes_and_history_location(self) -> None:
        git = replace(self.report, scope="git")
        record(self.directory, self.request, git)
        self.assertIn("unavailable", record(self.directory, self.request, git).reason)
        with self.assertRaises(ValueError):
            record(self.root / "history", self.request, self.report)

    def test_real_cli_keeps_json_and_verdict(self) -> None:
        for source, expected in (("eval(text)", 1), ("x = 1", 0)):
            (self.root / "module.py").write_text(source, encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output), redirect_stderr(StringIO()):
                code = main([str(self.root), "--history-dir", str(self.directory), "--format", "json"])
            self.assertEqual(code, expected)
            self.assertEqual(json.loads(output.getvalue())["files_scanned"], 1)
        pages = [p.read_text(encoding="utf-8") for p in self.directory.glob("dashboard-*.html")]
        self.assertEqual(len(pages), 2)
        self.assertTrue(any("1 no longer observed" in page for page in pages))
