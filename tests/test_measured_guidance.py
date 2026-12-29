"""Recommendation measurements must follow each finding through every renderer."""
import unittest

from codeaudit.domain.ast_rules import analyze_ast, default_strategies
from codeaudit.domain.models import Report, Severity
from codeaudit.presentation.formatters import render_report
from codeaudit.presentation.html_report import render_html
from codeaudit.presentation.sarif import to_sarif


class GuidanceTest(unittest.TestCase):
    def test_all_six_measurements(self):
        samples = (
            ("DES001", "def f():\n" + "    if a: return 1\n" * 10, "complexity 11"),
            ("DES002", "def f():\n" + "    pass\n" * 80, "81 lines"),
            ("DES003", "def f():\n" + "".join("    " * i + "if a:\n" for i in range(1, 6))
             + "    " * 6 + "pass", "Depth 5"),
            ("DEBT001", "def f(a,b,c,d,e,f,g,h): pass", "8 named parameters"),
            ("SOL001", "class C:\n" + "".join(
                f"    def f{i}(self): return self.x{i // 2}\n" for i in range(6)), "3 separate groups"),
            ("SOL002", "class C(Protocol):\n" + "".join(
                f"    def f{i}(self): ...\n" for i in range(9)), "9 public methods"),
        )
        for rule, source, expected in samples:
            with self.subTest(rule=rule):
                items = analyze_ast(source, "app.py", default_strategies(True))
                self.assertEqual([f.rule for f in items], [rule])
                self.assertIn(expected, items[0].remediation)
                report = Report(tuple(items), (), 1, Severity.HIGH)
                for fmt in ("text", "json", "sarif"):
                    self.assertIn(expected, render_report(report, fmt))
                self.assertIn(expected, render_html(report))
                self.assertEqual(report.exit_code, 0)

    def test_per_location_and_no_source_values(self):
        source = ("def private_marker(a,b,c,d,e,f,g,h): pass\n"
                  "def another(a,b,c,d,e,f,g,h,i): pass\n")
        items = analyze_ast(source, "app.py", default_strategies(True))
        report = Report(tuple(items), (), 1, Severity.LOW)
        results = to_sarif(report)["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        for n, result in enumerate(results, 8):
            self.assertIn(f"{n} named parameters", result["properties"]["remediation"])
        self.assertNotIn("private_marker", render_report(report, "json"))
        self.assertEqual(report.exit_code, 1)

    def test_default_rules_keep_standard_help(self):
        items = analyze_ast("assert ready", "app.py", default_strategies())
        report = Report(tuple(items), (), 1, Severity.HIGH)
        self.assertNotIn("remediation", to_sarif(report)["runs"][0]["results"][0]["properties"])
