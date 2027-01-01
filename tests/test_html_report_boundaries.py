"""Boundary cases for standalone and history-enabled HTML reports."""
from dataclasses import replace
import unittest

from codeaudit.domain.history import History, Run
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.presentation.html_report import render_html
from codeaudit.presentation.mutation_summary import Counts, MutationSummary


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


    def test_summary_sections_keep_counts_and_document_order(self):
        findings = (
            Finding("SOL001", Severity.LOW, "app.py", 1, "issue", "fix"),
            Finding("DES003", Severity.MEDIUM, "app.py", 2, "issue", "fix"),
            Finding("SEC001", Severity.HIGH, "app.py", 3, "issue", "fix"),
            Finding("SEC001", Severity.HIGH, "app.py", 4, "issue", "fix"),
        )
        report = replace(self.report, findings=findings, files_scanned=2,
                         engine_status=(("builtin", "completed"),))
        history = History((Run(2, "2027-01-01", "fail", 2, 4, True),
                           Run(1, "2026-12-31", "pass", 2, 0, True)), "",
                          added=tuple((f.rule, f.severity.name, f.path, f.line) for f in findings))
        mutations = MutationSummary((Counts(1, 0), Counts(1, 1), None))
        before = report.to_dict()
        for use_history in (None, history):
            with self.subTest(history=use_history is not None):
                page = render_html(report, history=use_history, mutations=mutations)
                headings = (
                    "CodeAudit mutation testing", "Findings by severity",
                    "SOLID findings by principle", "Refactoring review priorities",
                    "Technical debt review signals", "Audit context",
                )
                offsets = [page.index(title) for title in headings]
                self.assertEqual(offsets, sorted(offsets))
                for title in headings:
                    self.assertEqual(page.count(f"<h2>{title}</h2>"), 1)
                for level, count in (("CRITICAL", 0), ("HIGH", 2), ("MEDIUM", 1), ("LOW", 1)):
                    self.assertIn(f'<meter aria-label="{level}" max="4" value="{count}"></meter><b>{count}</b>',
                                  page)
                self.assertLess(page.index("Audit context"), page.index('<article class="low">'))
                self.assertEqual(report.to_dict(), before)
