"""INT002 conservative local overwrite review."""
import unittest

from codeaudit.domain.models import Severity
from tests.harness_helpers import analyze


class OverwrittenAssignmentTest(unittest.TestCase):
    def findings(self, source: str, path: str = "app.py", enabled: bool = True):
        return [f for f in analyze(source, path, enabled) if f.rule == "INT002"]

    def test_consecutive_literal_assignments(self):
        findings = self.findings("def run():\n    value = 1\n    value = 2\n    return value\n")
        self.assertEqual([f.line for f in findings], [2])
        self.assertEqual(findings[0].severity, Severity.LOW)
        self.assertNotIn("value", findings[0].remediation)

    def test_three_stores_report_first_two(self):
        source = "def run():\n    x = 1\n    x = 2\n    x = 3\n    return x\n"
        self.assertEqual([f.line for f in self.findings(source)], [2, 3])

    def test_literal_kinds(self):
        source = "def run():\n    x = None\n    x = 'a'\n    x = False\n"
        self.assertEqual([f.line for f in self.findings(source)], [2, 3])

    def test_read_between_stores(self):
        self.assertEqual(self.findings("def run():\n    x = 1\n    print(x)\n    x = 2\n"), [])

    def test_different_names_and_nonadjacent_stores(self):
        self.assertEqual(self.findings("def run():\n    x = 1\n    y = 2\n    x = 3\n"), [])

    def test_nonliteral_expressions_skipped(self):
        for first, second in (("x = call()", "x = 2"), ("x = 1", "x = call()"),
                              ("x = 1", "x = x + 1"), ("x = 1", "x = [2]")):
            with self.subTest(first=first, second=second):
                self.assertEqual(self.findings(f"def run():\n    {first}\n    {second}\n"), [])

    def test_non_simple_targets_skipped(self):
        for first, second in (("x = y = 1", "x = 2"), ("x: int = 1", "x = 2"),
                              ("obj.x = 1", "obj.x = 2"), ("obj[0] = 1", "obj[0] = 2"),
                              ("x, y = 1, 2", "x = 2"), ("x = 1", "x += 2")):
            with self.subTest(first=first, second=second):
                self.assertEqual(self.findings(f"def run():\n    {first}\n    {second}\n"), [])

    def test_module_and_class_scope_skipped(self):
        self.assertEqual(self.findings("x = 1\nx = 2\nclass C:\n    x = 1\n    x = 2\n"), [])

    def test_global_and_nonlocal_skipped(self):
        source = ("x = 0\ndef outer():\n    global x\n    x = 1\n    x = 2\n"
                  "    y = 0\n    def inner():\n        nonlocal y\n        y = 1\n        y = 2\n")
        self.assertEqual(self.findings(source), [])

    def test_branch_suites_not_inferred(self):
        source = ("def run(flag):\n    if flag:\n        x = 1\n        x = 2\n"
                  "    else:\n        x = 3\n    x = 4\n")
        self.assertEqual(self.findings(source), [])

    def test_nested_and_async_functions(self):
        source = ("async def outer():\n    x = 1\n    x = 2\n"
                  "    def inner():\n        y = 1\n        y = 2\n")
        self.assertEqual([f.line for f in self.findings(source)], [2, 5])

    def test_discard_name_skipped(self):
        self.assertEqual(self.findings("def run():\n    _ = 1\n    _ = 2\n"), [])

    def test_opt_in_and_test_exclusion(self):
        source = "def run():\n    x = 1\n    x = 2\n"
        self.assertEqual(self.findings(source, enabled=False), [])
        self.assertEqual(self.findings(source, path="test_example.py"), [])

    def test_target_source_not_executed(self):
        source = "raise RuntimeError('not executed')\ndef run():\n    x = 1\n    x = 2\n"
        self.assertEqual([f.line for f in self.findings(source)], [3])
