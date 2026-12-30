"""Preserve the distinction between direct expressions and nested scopes."""
import ast
import unittest

from codeaudit.domain import design_rules as rules


class DesignRuleBoundaryTest(unittest.TestCase):
    def test_constant_equality_depends_on_assertion_form(self):
        tree = ast.parse("""def test_values(self):
    assert 1 == 1
    self.assertEqual(1, 1)
    self.assertTrue(1 == 1)
    assert 1 == 1 == 1
""")
        lines = [node.lineno for node in ast.walk(tree)
                 if isinstance(node, (ast.Call, ast.Assert)) and rules.constant_assertion(node)]
        self.assertEqual(sorted(lines), [2, 3])

    def test_context_shape_preserves_unpacking_exclusions(self):
        tree = ast.parse("""def test_errors(self):
    pytest.raises(ValueError, match="message")
    pytest.raises(*errors)
    self.assertRaisesRegex(ValueError, "pattern", msg="message")
    self.assertRaises(ValueError, **options)
    pytest.raises(ValueError, operation)
""")
        self.assertEqual(list(rules.test_quality_violations(tree, "test_errors.py", True)),
                         [("missing_exception", 2), ("missing_exception", 4)])

    def test_awaited_operation_and_assertion_are_distinct(self):
        for call, expected in (("await work()", True), ("factory()()", True),
                               ("self.fail()", False), ("mock.assert_called()", False)):
            with self.subTest(call=call):
                tree = ast.parse(f"async def test_op():\n try:\n  {call}\n except ValueError:\n  pass")
                findings = list(rules.test_quality_violations(tree, "test_op.py", True))
                self.assertEqual(("missing_exception", 2) in findings, expected)

    def test_async_private_receiver_and_nested_function(self):
        tree = ast.parse("""class C:
    async def _method(self, a, b, c, d, e, f, g):
        def nested(self, a, b, c, d, e, f, g): pass
""")
        self.assertEqual(list(rules.maintainability_violations(tree, "a.py", False)),
                         [("parameters", 3, 8)])

    def test_decorated_bridge_does_not_join_member_groups(self):
        tree = ast.parse("""class C:
    def first(self): return self.a
    def second(self): return self.first()
    async def third(self): return self.b
    def fourth(self): return self.b
    @property
    def bridge(self): return self.a, self.b
""")
        self.assertEqual(list(rules.maintainability_violations(tree, "a.py", False)),
                         [("cohesion", 1, 2)])
