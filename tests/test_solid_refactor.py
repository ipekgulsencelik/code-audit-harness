"""Contracts introduced by the SOLID refactor: injection, substitution and extension points."""
import ast
from pathlib import Path
import unittest

from codeaudit.application.audit import GitAuditRequest
from codeaudit.application.graph_audit import merge_graph
from codeaudit.application.source_audit import audit_sources
from codeaudit.application.verification import EngineRegistry, run_verification
from codeaudit.bootstrap import default_audit_service
from codeaudit.domain.ast_rules import DESIGN_STRATEGIES, DesignStrategy, RuleContext, default_strategies
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.module_graph import GraphPolicy, analyze_graph
from codeaudit.domain.ports import AuditContext, SourceFile
from codeaudit.infrastructure.git_audit_adapter import LocalGitAudit
from codeaudit.presentation.formatters import FORMATTERS, render_report


class MemorySource:
    def __init__(self, entries):
        self._entries = entries

    def entries(self):
        yield from self._entries


class BrokenEngine:
    name = "broken"

    def analyze(self, context):
        raise ValueError("unexpected engine bug")


class FlagEveryFile:
    def evaluate(self, context):
        return (Finding("CUSTOM001", Severity.HIGH, context.path, 1, "m", "r"),)


class SubstitutionTest(unittest.TestCase):
    def test_any_engine_failure_is_incomplete(self):
        report = run_verification(Report((), (), 1, Severity.HIGH),
                                  AuditContext(Path("."), frozenset({"a.py"})),
                                  EngineRegistry((BrokenEngine(),)), ("broken",))
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(dict(report.engine_status)["broken"], "incomplete")

    def test_git_adapter_reports_instead_of_raising(self):
        report = LocalGitAudit(default_strategies).run(GitAuditRequest(Path("."), "no-such-ref"))
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(report.scope, "git-diff")


class InjectionTest(unittest.TestCase):
    def test_rule_set_is_injectable(self):
        report = audit_sources(MemorySource([SourceFile("a.py", b"x = 1\n")]),
                               strategies=(FlagEveryFile(),))
        self.assertEqual([f.rule for f in report.findings], ["CUSTOM001"])

    def test_default_rule_set(self):
        self.assertEqual(default_strategies(True)[-len(DESIGN_STRATEGIES):], DESIGN_STRATEGIES)
        self.assertNotIn(DESIGN_STRATEGIES[0], default_strategies(False))

    def test_design_checks_are_independent_strategies(self):
        source = "import fastapi\ndef f(a,b,c,d,e,f,g,h):\n" + "\n".join("    pass" for _ in range(81))
        source += ("\nclass Base:\n    def run(self, value=None, option=None): return value\n    def typed(self, value: object) -> str: return 'a'\n"
                   "class Child(Base):\n    def run(self, mode, /, *, extra): return mode\n    def typed(self, value: str) -> object: return value\n")
        source += ("\ndef dispatch(value):\n"
                   "    if isinstance(value, A): return 1\n"
                   "    elif isinstance(value, B): return 2\n"
                   "    elif isinstance(value, C): return 3\n")
        source += "\nimport httpx\nclient = httpx.Client()\n"
        source += "\ndef unreachable():\n    return 1\n    consume()\n"
        source += "\ndef overwritten():\n    x = 1\n    x = 2\n"
        source += "\ndef shared(items=[]):\n    return items\n"
        context = RuleContext(ast.parse(source), "app/domain/m.py", {}, False)
        per_check = [{f.rule for f in strategy.evaluate(context)} for strategy in DESIGN_STRATEGIES]
        self.assertEqual(per_check, [{"ARC001"}, {"DES002"}, {"DEBT001"}, {"SOL003", "SOL004", "SOL005", "SOL006", "SOL007", "SOL008"}, {"SOL009"}, {"SOL010"}, {"INT001"}, {"INT002"}, {"INT003"}, set()])
        self.assertEqual({f.rule for f in DesignStrategy().evaluate(context)}, {"ARC001", "DES002", "DEBT001", "SOL003", "SOL004", "SOL005", "SOL006", "SOL007", "SOL008", "SOL009", "SOL010", "INT001", "INT002", "INT003"})

    def test_composition_root_wires_all_engines(self):
        self.assertEqual(default_audit_service().engine_names, ("ruff", "bandit", "mypy"))


class FormatterRegistryTest(unittest.TestCase):
    def test_registered_formats(self):
        report = Report((), (), 1, Severity.HIGH)
        self.assertEqual(set(FORMATTERS), {"text", "json", "sarif"})
        for name in FORMATTERS:
            self.assertTrue(render_report(report, name))
        with self.assertRaises(ValueError):
            render_report(report, "xml")


class ModuleGraphLayersTest(unittest.TestCase):
    policy = GraphPolicy("app", "src")

    def test_in_memory_analysis(self):
        findings = analyze_graph({"src/app/a.py": b"import app.ghost\n"}, self.policy)
        self.assertEqual([f.rule for f in findings], ["MOD001"])

    def test_incomplete_sources(self):
        report = merge_graph(Report((), (), 1, Severity.HIGH), None, self.policy)
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(dict(report.engine_status)["module-graph"], "incomplete")


if __name__ == "__main__":
    unittest.main()
