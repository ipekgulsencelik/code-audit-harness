"""Behavioral boundaries for literal lookups and local AST rules."""
import ast
from typing import cast
import unittest

from codeaudit.domain import ast_rules as rules


def lines(source: str, rule: str) -> list[int]:
    findings = rules.analyze_ast(source, "sample.py", rules.default_strategies())
    return [item.line for item in findings if item.rule == rule]


class AstRuleBoundaryTest(unittest.TestCase):
    def test_import_return_conventions_and_aliases(self):
        for source, expected in (
            ('__import__("pkg.tools")', "pkg"),
            ('loader("pkg.tools")', "pkg.tools"),
            ('loader("pkg..tools")', ""),
            ('getattr(pkg, "tools", None)', "pkg.tools"),
            ('getattr(pkg, "bad.name")', ""),
        ):
            with self.subTest(source=source):
                call = ast.parse(source, mode="eval").body
                self.assertIsInstance(call, ast.Call)
                aliases = {"loader": "importlib.import_module"}
                self.assertEqual(rules.dynamic_name(cast(ast.Call, call), aliases), expected)

    def test_interpolation_in_nested_operands(self):
        for source, expected in (
            ('"a" + ("b" + "c")', False),
            ('"a" + ("b" + name)', True),
            ('f"fixed" + "x"', False),
            ('"{}".format()', False),
            ('"prefix" + "{}".format()', True),
            ('"{x}".format(x=value)', True),
        ):
            with self.subTest(source=source):
                self.assertEqual(rules.interpolated(ast.parse(source, mode="eval").body), expected)

    def test_assignment_shapes_keep_only_local_names(self):
        tree = ast.parse("""a = b = f"{value}"
c: str = "prefix" + value
d: str
e += value
f %= values
g += "fixed"
obj.field = f"{value}"
def other():
    nested = f"{value}"
""")
        self.assertEqual(rules.tainted_names(tree), {"a", "b", "c", "e", "f"})

    def test_query_argument_and_scope_boundaries(self):
        source = """query = f"SELECT {field}"
db.execute(query)
db.execute()
db.execute("fixed", query)
db.executemany(query, rows)
db.executescript(f"SELECT {field}")
async def other(query):
    db.execute(query)
"""
        self.assertEqual(sorted(lines(source, "SEC006")), [2, 5, 6])

    def test_literal_keys_keywords_and_environment_alias(self):
        source = """import os as env
settings = {**defaults, "api_key": "sample-value"}
connect(**options, token="sample-value")
env.putenv("API_KEY", "sample-value")
connect(token="placeholder")
"""
        self.assertEqual(sorted(lines(source, "SEC005")), [2, 3, 4])
