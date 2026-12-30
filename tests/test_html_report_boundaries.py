"""Boundary cases for standalone and history-enabled HTML reports."""
from dataclasses import replace
import unittest

from codeaudit.domain.history import History, Run
from codeaudit.domain.models import Report, Severity
from codeaudit.presentation.html_report import render_html


class HtmlReportBoundaryTest(unittest.TestCase):
    def setUp(self):
        self.report = Report((), (), 0, Severity.HIGH)

    def test_empty_history_still_enables_dashboard_script(self):
        standalone = render_html(self.report)
        dashboard = render_html(self.report, history=History((), "First run"))
        self.assertNotIn("script-src", standalone)
        self.assertNotIn("<script>", standalone)
        self.assertIn("script-src 'sha256-", dashboard)
        self.assertEqual(dashboard.count("<script>"), 1)

    def test_trend_scaling_ignores_partial_runs_and_missing_denominators(self):
        runs = (
            Run(3, "2026-01-03", "incomplete", 1, 100, False),
            Run(2, "2026-01-02", "pass", 0, 0, True),
            Run(1, "2026-01-01", "fail", 2, 3, True),
        )
        html = render_html(self.report, history=History(runs, ""))
        table = html.split('<table id="trends">', 1)[1].split("</table>", 1)[0]
        self.assertLess(table.index("#1"), table.index("#3"))
        self.assertEqual(table.count('class="missing"'), 3)
        self.assertEqual(table.count("width:100.0000%"), 2)
        self.assertIn("<b>1.50</b>", table)

    def test_unpinned_policy_and_errors_remain_escaped_in_order(self):
        report = replace(self.report, graph_policy_sha256="<digest>", errors=("<error>",))
        html = render_html(report)
        self.assertIn("Unpinned", html)
        self.assertLess(html.index("&lt;digest&gt;"), html.index("&lt;error&gt;"))
        self.assertLess(html.index("&lt;error&gt;"), html.index("Findings by severity"))

    def test_engine_only_context_escapes_both_fields(self):
        html = render_html(replace(self.report, engine_status=(("<engine>", "a&b"),)))
        self.assertIn("<h2>Audit context</h2>", html)
        self.assertIn("&lt;engine&gt; · a&amp;b", html)
        self.assertNotIn("Base <code>", html)
        self.assertNotIn("Head <code>", html)
