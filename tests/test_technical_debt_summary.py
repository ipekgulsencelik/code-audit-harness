"""Technical debt observations use the existing comparison contract."""
from dataclasses import replace
import unittest

from codeaudit.domain.history import History, Run, compare, locations
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.review_categories import REVIEW_CATEGORIES, REVIEW_RULES
from codeaudit.presentation.html_report import render_html
from codeaudit.presentation.technical_debt_summary import render_technical_debt_summary


def item(rule: str, line: int = 1, level: Severity = Severity.LOW) -> Finding:
    return Finding(rule, level, "app.py", line, "Issue", "Review")


def report(*findings: Finding) -> Report:
    return Report(findings, (), 3, Severity.HIGH)


def history(old: Report, new: Report) -> History:
    recent = (
        Run(2, "2026-12-17 10:00", "PASS", new.files_scanned, len(new.findings), not new.errors),
        Run(1, "2026-12-16 10:00", "PASS", old.files_scanned, len(old.findings), not old.errors),
    )
    return compare(recent, locations(old), new)


def row(label: str, *values: int | str) -> str:
    return f'<tr><th scope="row">{label}</th>' + "".join(
        f"<td>{value}</td>" for value in values) + "</tr>"


class TechnicalDebtSummaryTest(unittest.TestCase):
    def test_category_partition(self):
        ids = [rule for _, rules in REVIEW_CATEGORIES for rule in rules]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), REVIEW_RULES)
        self.assertEqual(len(ids), 17)

    def test_current_categories_and_exclusions(self):
        data = report(item("ARC002"), item("DES003"), item("DEBT001"), item("SOL010"),
                      item("SEC001"), item("TST001"), item("SOL011"))
        page = render_technical_debt_summary(data, None)
        for label, _ in REVIEW_CATEGORIES:
            self.assertIn(row(label, 1, "N/A", "N/A", "N/A"), page)

    def test_multiplicity_and_comparable_changes(self):
        old = report(item("SOL001"), item("SOL001"), item("DES001"))
        new = report(item("SOL001"), item("SOL002"), item("DEBT001"))
        section = render_technical_debt_summary(new, history(old, new))
        self.assertIn(row("SOLID", 2, 1, 1, 1), section)
        self.assertIn(row("Complexity and maintainability", 0, 0, 0, 1), section)
        self.assertIn(row("Parameter design", 1, 1, 0, 0), section)

    def test_line_move_and_severity_change(self):
        old = report(item("SOL001"), item("DES001", level=Severity.MEDIUM))
        new = report(item("SOL001", line=2), item("DES001", level=Severity.LOW))
        section = render_technical_debt_summary(new, history(old, new))
        self.assertIn(row("SOLID", 1, 1, 0, 1), section)
        self.assertIn(row("Complexity and maintainability", 1, 1, 0, 1), section)
        self.assertIn("does not confirm remediation", section)

    def test_zero_counts_on_comparable_runs(self):
        data = report()
        section = render_technical_debt_summary(data, history(data, data))
        for label, _ in REVIEW_CATEGORIES:
            self.assertIn(row(label, 0, 0, 0, 0), section)
        self.assertNotIn("N/A", section)

    def test_partial_current_and_previous(self):
        data = report(item("SOL001"))
        partial = replace(data, errors=("missing",))
        for old, new in ((data, partial), (partial, data)):
            with self.subTest(current=new.errors):
                section = render_technical_debt_summary(new, history(old, new))
                self.assertIn(row("SOLID", 1, "N/A", "N/A", "N/A"), section)
                self.assertEqual("Partial evidence" in section, bool(new.errors))

    def test_git_and_first_run_unavailable(self):
        data = report(item("SOL001"))
        git = replace(data, scope="git-diff")
        for current, previous in ((git, history(data, git)),
                                  (data, History((), "First run"))):
            with self.subTest(scope=current.scope):
                self.assertIn(row("SOLID", 1, "N/A", "N/A", "N/A"),
                              render_technical_debt_summary(current, previous))

    def test_html_history_and_report_unchanged(self):
        data = report(item("SOL009"))
        before = data.to_dict()
        evidence = history(report(), data)
        page = render_html(data, history=evidence)
        self.assertIn(render_technical_debt_summary(data, evidence), page)
        self.assertIn(render_technical_debt_summary(data, None), render_html(data))
        self.assertEqual(data.to_dict(), before)
        self.assertEqual(data.exit_code, 0)


    def test_noncomparable_history_cannot_supply_stale_deltas(self):
        data = report(item("SOL001"))
        comparable = history(report(), data)
        stale = replace(comparable, absent=locations(data))
        scenarios = (
            replace(stale, reason="Comparison unavailable"),
            replace(stale, recent=stale.recent[:1]),
            replace(stale, recent=(replace(stale.recent[0], complete=False), stale.recent[1])),
            replace(stale, recent=(stale.recent[0], replace(stale.recent[1], complete=False))),
        )
        for evidence in scenarios:
            with self.subTest(evidence=evidence):
                section = render_technical_debt_summary(data, evidence)
                self.assertIn(row("SOLID", 1, "N/A", "N/A", "N/A"), section)
                self.assertIn("Change comparison unavailable", section)
                self.assertNotIn("Partial evidence", section)

    def test_comparable_unrelated_changes_do_not_affect_category_rows(self):
        old = report(item("SOL001"), item("SEC001"))
        new = report(item("SOL001"), item("TST001"))
        section = render_technical_debt_summary(new, history(old, new))
        self.assertIn(row("SOLID", 1, 0, 1, 0), section)
        for label in ("Architecture", "Complexity and maintainability", "Parameter design"):
            self.assertIn(row(label, 0, 0, 0, 0), section)
        self.assertNotIn("N/A", section)
