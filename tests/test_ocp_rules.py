"""SOL009 explicit type-dispatch review signals."""
import unittest

from codeaudit.domain.models import Severity
from tests.harness_helpers import analyze


def chain(*conditions: str) -> str:
    return "def dispatch(value, other=None):\n" + "".join(
        f"    {'if' if index == 0 else 'elif'} {condition}:\n        return {index}\n"
        for index, condition in enumerate(conditions)
    )


class TypeDispatchTest(unittest.TestCase):
    def findings(self, source: str, path: str = "app.py", enabled: bool = True):
        return [item for item in analyze(source, path, enabled) if item.rule == "SOL009"]

    def test_three_types(self):
        results = self.findings(chain("isinstance(value, A)", "isinstance(value, B)",
                                      "isinstance(value, C)"))
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].line, 2)
        self.assertEqual(results[0].severity, Severity.LOW)
        self.assertIn("3 distinct", results[0].remediation)
        self.assertNotIn("value", results[0].remediation)

    def test_four_types_single_finding(self):
        results = self.findings(chain(*(f"isinstance(value, T{i})" for i in range(4))))
        self.assertEqual(len(results), 1)
        self.assertIn("4 distinct", results[0].remediation)

    def test_two_types_below_threshold(self):
        self.assertEqual(self.findings(chain("isinstance(value, A)", "isinstance(value, B)")), [])

    def test_repeated_types_not_counted(self):
        self.assertEqual(self.findings(chain("isinstance(value, A)", "isinstance(value, B)",
                                             "isinstance(value, A)")), [])

    def test_different_subjects_skipped(self):
        self.assertEqual(self.findings(chain("isinstance(value, A)", "isinstance(other, B)",
                                             "isinstance(value, C)")), [])

    def test_mixed_chain_not_partially_counted(self):
        self.assertEqual(self.findings(chain("value is None", "isinstance(value, A)",
                                             "isinstance(value, B)", "isinstance(value, C)")), [])
        self.assertEqual(self.findings(chain("isinstance(value, A)", "isinstance(value, B)",
                                             "isinstance(value, C)", "value is None")), [])

    def test_complex_conditions_skipped(self):
        for condition in ("isinstance(value, (B, C))", "isinstance(value, pkg.B)",
                          "isinstance(value, B) and enabled", "isinstance(value.attr, B)"):
            with self.subTest(condition=condition):
                self.assertEqual(self.findings(chain("isinstance(value, A)", condition,
                                                     "isinstance(value, C)")), [])

    def test_separate_if_statements_not_combined(self):
        source = chain("isinstance(value, A)", "isinstance(value, B)",
                       "isinstance(value, C)").replace("elif ", "if ")
        self.assertEqual(self.findings(source), [])

    def test_nested_else_if_not_confused_with_elif(self):
        source = ("def dispatch(value):\n"
                  "    if enabled:\n        return None\n"
                  "    else:\n        if isinstance(value, A): return 1\n"
                  "        elif isinstance(value, B): return 2\n"
                  "        elif isinstance(value, C): return 3\n")
        self.assertEqual([f.line for f in self.findings(source)], [5])

    def test_final_else_allowed(self):
        source = chain("isinstance(value, A)", "isinstance(value, B)",
                       "isinstance(value, C)") + "    else:\n        return None\n"
        self.assertEqual(len(self.findings(source)), 1)

    def test_opt_in_and_test_exclusion(self):
        source = chain("isinstance(value, A)", "isinstance(value, B)", "isinstance(value, C)")
        self.assertEqual(self.findings(source, enabled=False), [])
        self.assertEqual(self.findings(source, path="test_dispatch.py"), [])

    def test_source_never_executed(self):
        source = "raise RuntimeError('not executed')\n" + chain(
            "isinstance(value, A)", "isinstance(value, B)", "isinstance(value, C)")
        self.assertEqual(len(self.findings(source)), 1)
