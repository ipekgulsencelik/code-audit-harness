"""Lexical scope boundaries for import resolution."""
import ast
import unittest

from codeaudit.domain.alias_scopes import index_aliases


class AliasScopeBoundaryTests(unittest.TestCase):
    def test_star_import_only_exposes_public_direct_members(self):
        tree = ast.parse("from pkg import *\nfrom .other import *")
        risky = frozenset({"pkg.run", "pkg._hidden", "pkg.sub.call", "other.action"})
        root, _ = index_aliases(tree, risky)
        self.assertEqual(dict(root), {"run": "pkg.run"})

    def test_explicit_alias_precedes_local_and_starred_names(self):
        tree = ast.parse("from pkg import *\nrun = 1\nfrom .tools import work as run")
        root, _ = index_aliases(tree, frozenset({"pkg.run"}))
        self.assertEqual(root["run"], "<relative>")
        self.assertEqual(root.starred["run"], "pkg.run")

    def test_exception_and_pattern_captures_bind_locals(self):
        tree = ast.parse(
            "try: pass\nexcept Exception as err: pass\n"
            "match value:\n    case {'key': [head, *tail], **rest}: pass\n"
        )
        root, _ = index_aliases(tree, frozenset())
        self.assertEqual(root.locals, {"err", "head", "tail", "rest"})

    def test_first_iterable_uses_class_scope_and_body_skips_it(self):
        tree = ast.parse(
            "import outer as source\nclass C:\n"
            "    import inner as source\n"
            "    values = [source for x in source if source for y in source]\n"
        )
        _, scopes = index_aliases(tree, frozenset())
        comp = next(node for node in ast.walk(tree) if isinstance(node, ast.ListComp))
        first, second = comp.generators
        self.assertEqual(scopes[first.iter]["source"], "inner")
        for node in (first.target, first.ifs[0], second.iter, comp.elt):
            self.assertEqual(scopes[node]["source"], "outer")
            self.assertEqual(scopes[node]["x"], "<local>")
