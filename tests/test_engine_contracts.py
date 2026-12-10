import ast
from dataclasses import dataclass
from pathlib import Path
import tempfile
import unittest
from typing import Any, cast

from codeaudit.application.verification import EngineRegistry, run_verification
from codeaudit.bootstrap import default_registry
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.ports import AuditContext, EngineError, ProcessResult


@dataclass
class FakeEngine:
    name: str
    result: tuple = ()
    failure: bool = False

    def analyze(self, context):
        if self.failure:
            raise EngineError("unavailable")
        return self.result


class FakeRunner:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def run(self, module, args, cwd):
        self.calls.append((module, args, cwd))
        return self.result


class ContractTest(unittest.TestCase):
    def setUp(self):
        # Engines may write harness-owned config into the audit workspace.
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.context = AuditContext(Path(workspace.name), frozenset({"a.py"}))
        self.report = Report((), (), 1, Severity.HIGH)

    def test_new_engine_without_orchestrator_changes(self):
        finding = Finding("NEW-1", Severity.HIGH, "a.py", 1, "issue", "fix")
        registry = EngineRegistry((FakeEngine("new", (finding,)),))
        result = run_verification(self.report, self.context, registry, ("new",))
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(result.findings, (finding,))

    def test_failure_is_incomplete(self):
        registry = EngineRegistry((FakeEngine("bad", failure=True), FakeEngine("ok")))
        result = run_verification(self.report, self.context, registry, ("bad", "ok"))
        self.assertEqual(result.exit_code, 2)
        self.assertEqual(dict(result.engine_status), {"builtin": "completed", "bad": "incomplete", "ok": "completed"})

    def test_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            EngineRegistry((FakeEngine("same"), FakeEngine("same")))

    def test_invalid_evidence_rejected(self):
        finding = Finding("BAD", Severity.HIGH, "outside.py", 1, "issue", "fix")
        result = run_verification(self.report, self.context,
                                  EngineRegistry((FakeEngine("bad", (finding,)),)), ("bad",))
        self.assertEqual(result.exit_code, 2)

    def test_default_adapters_substitutable(self):
        for name, payload in (("ruff", "[]"), ("bandit", '{"errors":[],"results":[],"metrics":{}}'),
                              ("mypy", "")):
            with self.subTest(name=name):
                runner = FakeRunner(ProcessResult(0, payload))
                registry = default_registry(runner)
                self.assertEqual(registry.get(name).analyze(self.context), ())
                self.assertEqual(runner.calls[0][0], name)

    def test_bad_exit_code_contract(self):
        for name in default_registry().names:
            with self.subTest(name=name):
                registry = default_registry(FakeRunner(ProcessResult(2, "")))
                with self.assertRaises(EngineError):
                    registry.get(name).analyze(self.context)

    def test_inner_layers_do_not_import_concrete_adapters(self):
        root = Path(__file__).resolve().parents[1] / "src" / "codeaudit"
        for layer in ("domain", "application"):
            for path in (root / layer).rglob("*.py"):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom):
                        parts = (node.module or "").split(".")
                    elif isinstance(node, ast.Import):
                        parts = [p for alias in node.names for p in alias.name.split(".")]
                    else:
                        continue
                    self.assertFalse({"infrastructure", "bootstrap", "engines", "subprocess"} & set(parts), str(path))

    def test_malformed_finding_fields_fail_closed(self):
        for finding in (Finding("BAD", cast(Any, "high"), "a.py", 1, "issue", "fix"),
                        Finding("BAD", Severity.HIGH, cast(Any, []), 1, "issue", "fix"),
                        Finding("", Severity.HIGH, "a.py", 1, "issue", "fix"),
                        Finding("BAD", Severity.HIGH, "a.py", 1, cast(Any, None), "fix")):
            with self.subTest(finding=finding):
                registry = EngineRegistry((FakeEngine("bad", (finding,)),))
                report = run_verification(self.report, self.context, registry, ("bad",))
                self.assertEqual(report.exit_code, 2)
                self.assertEqual(dict(report.engine_status)["bad"], "incomplete")
