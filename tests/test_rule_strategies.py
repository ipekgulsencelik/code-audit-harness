import ast
import unittest

from codeaudit.domain.ast_rules import DEFAULT_STRATEGIES, RuleContext, analyze_ast
from codeaudit.domain.models import Finding, Severity
from tests.harness_helpers import analyze


class CustomRule:
    def evaluate(self, context: RuleContext):
        return tuple(Finding("CUSTOM001", Severity.LOW, context.path, node.lineno,
                             "Loop detected.", "Review loop.")
                     for node in ast.walk(context.tree) if isinstance(node, ast.For))


class RuleStrategyTest(unittest.TestCase):
    def test_extension_preserves_defaults(self):
        result = analyze("eval(x)\nfor i in items: pass", "app.py",
                         extra_strategies=(CustomRule(),))
        self.assertEqual([f.rule for f in result], ["SEC001", "CUSTOM001"])

    def test_custom_strategy_alone(self):
        result = analyze_ast("eval(x)\nfor i in items: pass", "app.py", (CustomRule(),))
        self.assertEqual([f.rule for f in result], ["CUSTOM001"])

    def test_all_builtin_strategies_match_contract(self):
        source = "eval(x)\nassert x"
        result = analyze_ast(source, "app.py", DEFAULT_STRATEGIES)
        self.assertEqual(result, analyze(source, "app.py"))

    def test_syntax_is_preserved(self):
        self.assertEqual([f.rule for f in analyze("return 1", "app.py",
                         extra_strategies=(CustomRule(),))], ["PY001"])

    def test_same_line_deduplication(self):
        self.assertEqual(len(analyze("eval(a); eval(b)", "app.py")), 1)

    def test_design_remains_opt_in(self):
        source = "def test_a():\n    pass"
        self.assertEqual(analyze(source, "test_a.py"), [])
        self.assertEqual([f.rule for f in analyze(source, "test_a.py", True)], ["TST002"])
