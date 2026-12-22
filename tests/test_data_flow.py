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

    def test_for_while_and_async_for(self):
        for header in ("for item in items:", "while ready:", "async for item in items:"):
            with self.subTest(header=header):
                source = f"async def run(items):\n    {header}\n        sent = False\n        sent = True\n        yield sent\n"
                self.assertEqual([f.line for f in self.findings(source)], [3])
                self.assertFalse(self.findings(source, enabled=False))
                self.assertFalse(self.findings(source, path="test_loop.py"))

    def test_nested_loop_in_branch_and_multiple_stores(self):
        source = ("def run(rows):\n    if rows:\n        for row in rows:\n"
                  "            for item in row:\n                n = 1\n"
                  "                n = 2\n                n = 3\n")
        self.assertEqual([f.line for f in self.findings(source)], [5, 6])

    def test_no_crossing_iteration_or_else_boundaries(self):
        source = ("def run(rows):\n    x = 1\n    for row in rows:\n        x = 2\n"
                  "        use(x)\n        x = 3\n    else:\n        x = 4\n"
                  "        x = 5\n    x = 6\n")
        self.assertFalse(self.findings(source))

    def test_loop_scope_boundaries(self):
        source = ("for item in items:\n    a = 1\n    a = 2\n"
                  "def outer():\n    class Local:\n        for item in items:\n"
                  "            b = 1\n            b = 2\n"
                  "    def inner():\n        for item in items:\n            c = 1\n            c = 2\n")
        self.assertEqual([f.line for f in self.findings(source)], [11])

    def test_loop_external_and_discard_names(self):
        source = ("def outer():\n    n = 0\n    def inner():\n        nonlocal n\n"
                  "        global shared\n        for item in items:\n"
                  "            shared = 1\n            shared = 2\n            n = 1\n"
                  "            n = 2\n            _ = 1\n            _ = 2\n")
        self.assertFalse(self.findings(source))

    def test_no_inference_across_loop_statements(self):
        for middle in ("use(x)", "if item: continue", "break", "x += 1", "x = read()"):
            with self.subTest(middle=middle):
                source = f"def run(items):\n    for item in items:\n        x = 1\n        {middle}\n        x = 2\n"
                self.assertFalse(self.findings(source))

    def test_loops_inside_handlers_and_match_cases(self):
        source = ("def run(rows):\n    try:\n        consume(rows)\n    except ValueError:\n"
                  "        for item in rows:\n            x = 0\n            x = 1\n"
                  "    match rows:\n        case [first, *rest]:\n            for item in rest:\n"
                  "                y = 0\n                y = 1\n")
        self.assertEqual([f.line for f in self.findings(source)], [6, 11])
