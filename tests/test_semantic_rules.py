"""INT003 direct mutable default expressions are evaluated once."""
import unittest

from codeaudit.domain.models import Severity
from tests.harness_helpers import analyze


class MutableDefaultTest(unittest.TestCase):
    def findings(self, source: str, path: str = "app.py", enabled: bool = True):
        return [f for f in analyze(source, path, enabled) if f.rule == "INT003"]

    def test_list_default(self):
        results = self.findings("def run(items=[]):\n    return items\n")
        self.assertEqual([f.line for f in results], [1])
        self.assertEqual(results[0].severity, Severity.MEDIUM)
        self.assertIn("1 mutable default", results[0].remediation)

    def test_dict_and_set_defaults(self):
        results = self.findings("def run(a={}, b={1}):\n    return a, b\n")
        self.assertEqual(len(results), 1)
        self.assertIn("2 mutable default", results[0].remediation)

    def test_comprehension_defaults(self):
        source = ("def run(a=[x for x in values], b={x for x in values}, "
                  "c={x: x for x in values}):\n    return a, b, c\n")
        results = self.findings(source)
        self.assertEqual(len(results), 1)
        self.assertIn("3 mutable default", results[0].remediation)

    def test_positional_only_and_keyword_only_defaults(self):
        results = self.findings("def run(a=[], /, *, b={}, c):\n    return a, b, c\n")
        self.assertEqual(len(results), 1)
        self.assertIn("2 mutable default", results[0].remediation)

    def test_immutable_defaults_skipped(self):
        source = "def run(a=None, b=1, c='x', d=(1, 2), e=False):\n    return a, b, c, d, e\n"
        self.assertEqual(self.findings(source), [])

    def test_calls_and_names_not_resolved(self):
        source = "def run(a=list(), b=dict(), c=set(), d=DEFAULT):\n    return a, b, c, d\n"
        self.assertEqual(self.findings(source), [])

    def test_nested_mutability_not_inferred(self):
        source = "def run(a=([],), b=(x for x in values)):\n    return a, b\n"
        self.assertEqual(self.findings(source), [])

    def test_initialization_inside_function(self):
        source = "def run(items=None):\n    if items is None:\n        items = []\n    return items\n"
        self.assertEqual(self.findings(source), [])

    def test_async_and_nested_functions(self):
        source = ("async def outer(items=[]):\n"
                  "    def inner(mapping={}):\n        return mapping\n"
                  "    return items\n")
        self.assertEqual([f.line for f in self.findings(source)], [1, 2])

    def test_lambda(self):
        self.assertEqual([f.line for f in self.findings("run = lambda items=[]: items\n")], [1])

    def test_source_literals_not_copied(self):
        source = "def run(unusual_identifier=['sensitive-literal']):\n    return unusual_identifier\n"
        results = self.findings(source)
        self.assertEqual(len(results), 1)
        self.assertNotIn("sensitive-literal", repr(results))
        self.assertNotIn("unusual_identifier", repr(results))

    def test_opt_in_and_test_exclusion(self):
        source = "def run(items=[]):\n    return items\n"
        self.assertEqual(self.findings(source, enabled=False), [])
        self.assertEqual(self.findings(source, path="test_example.py"), [])

    def test_no_target_execution(self):
        source = ("raise RuntimeError('not executed')\n"
                  "def run(items=[call()]):\n    return items\n")
        self.assertEqual([f.line for f in self.findings(source)], [2])
