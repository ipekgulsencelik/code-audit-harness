"""INT001 deliberately bounded control-flow evidence."""
import unittest

from codeaudit.domain.models import Severity
from tests.harness_helpers import analyze


class ReachabilityTest(unittest.TestCase):
    def findings(self, source: str, path: str = "app.py", enabled: bool = True):
        return [f for f in analyze(source, path, enabled) if f.rule == "INT001"]

    def test_return_suffix_once(self):
        results = self.findings("def run():\n    return 1\n    value = 2\n    print(value)\n")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].line, 3)
        self.assertEqual(results[0].severity, Severity.MEDIUM)
        self.assertNotIn("value", results[0].remediation)

    def test_raise_at_module_scope(self):
        results = self.findings("raise RuntimeError('never executed')\nprint('unreachable')\n")
        self.assertEqual([f.line for f in results], [2])

    def test_break_and_continue(self):
        for terminator in ("break", "continue"):
            with self.subTest(terminator=terminator):
                source = f"for x in items:\n    {terminator}\n    consume(x)\n"
                self.assertEqual([f.line for f in self.findings(source)], [3])

    def test_conditional_return_does_not_terminate_parent(self):
        source = "def run(flag):\n    if flag:\n        return 1\n    return 2\n"
        self.assertEqual(self.findings(source), [])

    def test_both_branches_terminate_not_inferred(self):
        source = ("def run(flag):\n    if flag:\n        return 1\n"
                  "    else:\n        return 2\n    consume()\n")
        self.assertEqual(self.findings(source), [])

    def test_independent_else_suite(self):
        source = ("def run(flag):\n    if flag:\n        return 1\n"
                  "    else:\n        return 2\n        consume()\n")
        self.assertEqual([f.line for f in self.findings(source)], [6])

    def test_finally_not_marked_unreachable(self):
        source = ("def run():\n    try:\n        return 1\n        consume()\n"
                  "    finally:\n        cleanup()\n")
        self.assertEqual([f.line for f in self.findings(source)], [4])

    def test_handler_suite(self):
        source = ("def run():\n    try:\n        work()\n"
                  "    except ValueError:\n        raise\n        consume()\n")
        self.assertEqual([f.line for f in self.findings(source)], [6])

    def test_match_case_suite(self):
        source = ("def run(x):\n    match x:\n        case 1:\n"
                  "            return 1\n            consume()\n"
                  "        case _:\n            return 2\n")
        self.assertEqual([f.line for f in self.findings(source)], [5])

    def test_async_and_nested_scopes(self):
        source = ("async def outer():\n    def inner():\n        return 1\n"
                  "        consume()\n    await work()\n    return 2\n    consume()\n")
        self.assertEqual([f.line for f in self.findings(source)], [4, 7])

    def test_opt_in_and_test_exclusion(self):
        source = "def run():\n    return 1\n    consume()\n"
        self.assertEqual(self.findings(source, enabled=False), [])
        self.assertEqual(self.findings(source, path="test_example.py"), [])

    def test_invalid_python_preserves_syntax_finding(self):
        self.assertEqual([f.rule for f in analyze("return 1\nconsume()\n", "app.py", True)],
                         ["PY001"])

    def test_ordinary_calls_not_assumed_to_terminate(self):
        self.assertEqual(self.findings("def run():\n    exit()\n    consume()\n"), [])
