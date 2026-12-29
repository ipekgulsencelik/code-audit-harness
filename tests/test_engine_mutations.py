"""Offline contracts for selected SOLID, AST and maintainability checks."""
import ast
import unittest

from codeaudit.domain.design_rules import maintainability_violations
from codeaudit.domain.dip_rules import client_construction_signals
from codeaudit.domain.semantic_rules import mutable_default_violations


class EngineTest(unittest.TestCase):
    def findings(self, iterator):
        # All fixtures are valid Python. Accessing the wrong node shape is a
        # contract violation. Leave unrelated runner errors inconclusive.
        try:
            return list(iterator)
        except AttributeError as exc:
            self.fail(f"Unexpected AST node access: {exc}")


class DependencyTest(EngineTest):
    def test_explicit_alias_and_shadowing(self):
        tree = ast.parse("import httpx as h\nh.Client()\ndef f(h): h.Client()\nunknown.Client()")
        self.assertEqual(self.findings(client_construction_signals(tree)), [("concrete_dependency", 2)])

    def test_direct_import_and_indirect_call(self):
        tree = ast.parse("from sqlite3 import connect as open_db\nopen_db()\nfactory().Client()")
        self.assertEqual(self.findings(client_construction_signals(tree)), [("concrete_dependency", 2)])


class MutableDefaultTest(EngineTest):
    def test_defaults_and_keyword_only(self):
        tree = ast.parse("def f(a=[], *, b={}, c=None): pass\ng = lambda v=(): v")
        self.assertEqual(self.findings(mutable_default_violations(tree, "a.py", False)),
                         [("mutable_default", 1, 2)])
        self.assertEqual(self.findings(mutable_default_violations(tree, "test_a.py", True)), [])

    def test_async_comprehension_and_lambda(self):
        tree = ast.parse("async def f(a=[i for i in xs]): pass\ng = lambda v={1}: v")
        self.assertEqual(self.findings(mutable_default_violations(tree, "a.py", False)),
                         [("mutable_default", 1, 1), ("mutable_default", 2, 1)])


class MaintainabilityTest(EngineTest):
    def test_parameter_boundary_and_bound_receiver(self):
        tree = ast.parse("class C:\n def f(self,a,b,c,d,e,f,g): pass\ndef g(a,b,c,d,e,f,g,*,h): pass")
        self.assertEqual(self.findings(maintainability_violations(tree, "a.py", False)),
                         [("parameters", 3, 8)])
        self.assertEqual(self.findings(maintainability_violations(tree, "test_a.py", True)), [])

    def test_nested_block_boundary(self):
        for depth in (4, 5):
            source = "def f():\n" + "".join(" " * n + "if ok:\n" for n in range(1, depth + 1))
            tree = ast.parse(source + " " * (depth + 1) + "pass")
            self.assertEqual(self.findings(maintainability_violations(tree, "a.py", False)),
                             [] if depth == 4 else [("nesting", 1, 5)])
