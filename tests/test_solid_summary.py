"""SOLID presentation counts observed findings without inferring coverage."""
from dataclasses import replace
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from codeaudit.cli import main
from codeaudit.domain.history import History
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.presentation.html_report import render_html
from codeaudit.presentation.solid_summary import render_solid_summary


def item(rule: str, severity: Severity = Severity.LOW) -> Finding:
    return Finding(rule, severity, "app.py", 1, "Issue", "Review")


def row(label: str, critical: int, high: int, medium: int, low: int) -> str:
    values = (critical, high, medium, low)
    return (f'<tr><th scope="row">{label}</th>'
            + "".join(f"<td>{n}</td>" for n in values)
            + f"<td><strong>{sum(values)}</strong></td></tr>")


class SolidSummaryTest(unittest.TestCase):
    def test_all_exact_rule_ids_mapped_once(self):
        report = Report(tuple(item(f"SOL{i:03d}") for i in range(1, 11)),
                        (), 1, Severity.HIGH)
        section = render_solid_summary(report)
        for label, count in (("S · Single Responsibility", 1), ("O · Open/Closed", 1),
                             ("L · Liskov Substitution", 6), ("I · Interface Segregation", 1),
                             ("D · Dependency Inversion", 1)):
            self.assertIn(row(label, 0, 0, 0, count), section)

    def test_severity_columns_and_multiplicity(self):
        report = Report((item("SOL003", Severity.CRITICAL), item("SOL004", Severity.HIGH),
                         item("SOL005", Severity.MEDIUM), item("SOL006"), item("SOL006")),
                        (), 1, Severity.HIGH)
        self.assertIn(row("L · Liskov Substitution", 1, 1, 1, 2), render_solid_summary(report))

    def test_unrelated_rules_excluded(self):
        report = Report(tuple(item(code) for code in ("ARC001", "ARC002", "SEC001",
                                                      "SOL011", "SOL001-extra", "<script>")),
                        (), 1, Severity.HIGH)
        section = render_solid_summary(report)
        self.assertEqual(section.count("<td><strong>0</strong></td>"), 5)
        self.assertNotIn("<script>", section)

    def test_zero_is_not_coverage(self):
        section = render_solid_summary(Report((), (), 1, Severity.HIGH))
        self.assertEqual(section.count("<td><strong>0</strong></td>"), 5)
        self.assertIn("not that a principle passed or was checked", section)

    def test_partial_counts_retained_even_on_fail(self):
        report = Report((item("SOL010", Severity.HIGH),), ("missing",), 1, Severity.HIGH)
        self.assertEqual(report.exit_code, 1)
        section = render_solid_summary(report)
        self.assertIn("Partial evidence", section)
        self.assertIn(row("D · Dependency Inversion", 0, 1, 0, 0), section)
        self.assertIn("<h1>FAIL</h1>", render_html(report))

    def test_same_summary_with_or_without_history(self):
        report = Report((item("SOL001"),), (), 1, Severity.HIGH)
        section = render_solid_summary(report)
        plain = render_html(report)
        dashboard = render_html(report, history=History((), "No history"))
        self.assertEqual(plain.count(section), 1)
        self.assertEqual(dashboard.count(section), 1)
        self.assertNotIn("<script", plain)

    def test_summary_does_not_modify_report(self):
        report = Report((item("SOL009"),), (), 1, Severity.HIGH)
        before = report.to_dict()
        render_solid_summary(report)
        self.assertEqual(report.to_dict(), before)
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(replace(report, fail_on=Severity.LOW).exit_code, 1)

    def test_cli_reports_real_solid_finding_without_changing_json(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "app"
            root.mkdir()
            (root / "model.py").write_text(
                "class Base:\n    def run(self): return 1\n"
                "class Child(Base):\n    def run(self, *, mode): return mode\n",
                encoding="utf-8",
            )
            output = StringIO()
            target = Path(tmp) / "report.html"
            with redirect_stdout(output), redirect_stderr(StringIO()):
                code = main([str(root), "--design-checks", "--format", "json",
                             "--html-report", str(target)])
            self.assertEqual(code, 0)
            self.assertEqual([f["rule"] for f in json.loads(output.getvalue())["findings"]],
                             ["SOL003"])
            self.assertIn(row("L · Liskov Substitution", 0, 0, 0, 1),
                          target.read_text(encoding="utf-8"))
