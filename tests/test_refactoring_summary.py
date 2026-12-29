"""Bounded file priorities from observed design findings."""
from dataclasses import replace
import unittest

from codeaudit.domain.history import History
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.presentation.html_report import render_html
from codeaudit.presentation.refactoring_summary import refactoring_priorities, render_refactoring_summary


def item(rule: str, path: str, level: Severity = Severity.LOW) -> Finding:
    return Finding(rule, level, path, 1, "Issue", "Review")


def report(*findings: Finding) -> Report:
    return Report(findings, (), 3, Severity.HIGH)


class RefactoringSummaryTest(unittest.TestCase):
    def test_severity_before_volume(self):
        data = report(item("ARC001", "z.py", Severity.HIGH),
                      *[item("SOL001", "a.py") for _ in range(20)])
        self.assertEqual([row.path for row in refactoring_priorities(data)], ["z.py", "a.py"])

    def test_counts_then_path_tiebreak(self):
        data = report(item("SOL001", "z.py"), item("SOL002", "z.py"),
                      item("SOL003", "b.py"), item("SOL004", "a.py"))
        self.assertEqual([row.path for row in refactoring_priorities(data)], ["z.py", "a.py", "b.py"])
        self.assertEqual(refactoring_priorities(data), refactoring_priorities(
            replace(data, findings=tuple(reversed(data.findings)))))

    def test_occurrences_and_distinct_rules(self):
        data = report(item("ARC003", "x.py", Severity.MEDIUM), item("SOL001", "x.py"),
                      item("SOL001", "x.py"))
        result, = refactoring_priorities(data)
        self.assertEqual(result.counts, (0, 0, 1, 2))
        self.assertEqual(result.rules, ("ARC003", "SOL001"))

    def test_exact_design_rule_scope(self):
        allowed = ("ARC001", "ARC002", "ARC003", "DES001", "DES002", "DES003",
                   "DEBT001", *(f"SOL{i:03d}" for i in range(1, 11)))
        excluded = ("SEC001", "TST001", "MYPY-override", "SOL011", "ARC001-extra")
        data = report(*(item(rule, "x.py") for rule in (*allowed, *excluded)))
        result, = refactoring_priorities(data)
        self.assertEqual(result.rules, tuple(sorted(allowed)))
        self.assertEqual(result.counts, (0, 0, 0, len(allowed)))

    def test_html_limit_and_full_report_retained(self):
        data = report(*(item("SOL001", f"file-{i:02d}.py") for i in range(12)))
        section = render_refactoring_summary(data)
        self.assertIn("Showing 10 of 12 files", section)
        self.assertIn("file-09.py", section)
        self.assertNotIn("file-10.py", section)
        page = render_html(data)
        self.assertIn("file-11.py", page)
        self.assertEqual(page.count("<article"), 12)

    def test_zero_and_partial_evidence(self):
        data = report(item("SEC001", "x.py", Severity.HIGH))
        self.assertIn("No matching findings observed", render_refactoring_summary(data))
        data = replace(data, errors=("missing input",))
        section = render_refactoring_summary(data)
        self.assertIn("Partial evidence", section)
        self.assertIn("does not establish", section)
        self.assertEqual(data.exit_code, 1)

    def test_untrusted_path_safely_rendered(self):
        path = "<script>x</script>&" + chr(0x202E) + chr(0xDCFF)
        data = report(item("SOL001", path))
        section = render_refactoring_summary(data)
        self.assertIn("&lt;script&gt;", section)
        self.assertNotIn("<script>", section)
        self.assertNotIn(chr(0x202E), section)
        section.encode("utf-8")

    def test_history_and_verdict_unchanged(self):
        data = report(item("DES001", "x.py", Severity.MEDIUM))
        before = data.to_dict()
        section = render_refactoring_summary(data)
        plain = render_html(data)
        dashboard = render_html(data, history=History((), "No history"))
        self.assertEqual(plain.count(section), 1)
        self.assertEqual(dashboard.count(section), 1)
        self.assertNotIn("<script", plain)
        self.assertEqual(data.to_dict(), before)
        self.assertEqual(data.exit_code, 0)
