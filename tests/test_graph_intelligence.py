"""INT004 graph fan-out review is explicit, local and opt-in."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from codeaudit.application.graph_audit import merge_graph
from codeaudit.domain.models import Report, Severity
from codeaudit.domain.module_graph import GraphPolicy, analyze_graph
from tests.harness_helpers import verify


POLICY = GraphPolicy("app", "src")


def sources(count: int = 8, *, name: str = "service.py") -> dict[str, bytes]:
    files = {f"src/app/m{i}.py": b"x = 1\n" for i in range(count)}
    files[f"src/app/{name}"] = "".join(f"import app.m{i}\n" for i in range(count)).encode()
    return files


def intelligence(files: dict[str, bytes]):
    return [f for f in analyze_graph(files, POLICY, design_checks=True) if f.rule == "INT004"]


class GraphIntelligenceTest(unittest.TestCase):
    def test_threshold_and_location(self):
        findings = intelligence(sources())
        self.assertEqual(len(findings), 1)
        self.assertEqual((findings[0].path, findings[0].line, findings[0].severity),
                         ("src/app/service.py", 1, Severity.LOW))
        self.assertIn("8 distinct", findings[0].remediation)

    def test_below_threshold(self):
        self.assertEqual(intelligence(sources(7)), [])

    def test_default_graph_unchanged(self):
        self.assertEqual(analyze_graph(sources(), POLICY), [])

    def test_repeated_external_and_self_edges_do_not_count(self):
        files = sources(7)
        files["src/app/service.py"] += (
            b"import app.m0 as alias\nimport app.service\nimport external\n"
            b"from app.m1 import symbol\n")
        self.assertEqual(intelligence(files), [])

    def test_relative_imports(self):
        files = sources()
        files["src/app/service.py"] = "".join(f"from . import m{i}\n" for i in range(8)).encode()
        self.assertEqual(len(intelligence(files)), 1)

    def test_unresolved_edges_excluded(self):
        files = sources(7)
        files["src/app/service.py"] += b"import app.missing\n"
        findings = analyze_graph(files, POLICY, design_checks=True)
        self.assertEqual([f.rule for f in findings], ["MOD001"])

    def test_package_initializers_and_tests_excluded(self):
        for name in ("__init__.py", "test_service.py", "service_test.py"):
            with self.subTest(name=name):
                self.assertEqual(intelligence(sources(name=name)), [])

    def test_numeric_only_guidance_and_stable_order(self):
        files = sources()
        files["src/app/another.py"] = files["src/app/service.py"]
        findings = intelligence(files)
        self.assertEqual([f.path for f in findings], ["src/app/another.py", "src/app/service.py"])
        self.assertNotIn("app.m0", repr(findings))
        self.assertEqual(findings, intelligence(dict(reversed(list(files.items())))))

    def test_incomplete_graph_fails_closed(self):
        report = merge_graph(Report((), (), 0, Severity.HIGH), None, POLICY, design_checks=True)
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(dict(report.engine_status)["module-graph"], "incomplete")
        self.assertFalse(report.findings)

    def test_snapshot_integration_and_gate(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, data in sources().items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            plain = verify(root, Severity.HIGH, False, (), graph_policy=POLICY)
            enabled = verify(root, Severity.HIGH, False, (), design_checks=True, graph_policy=POLICY)
            self.assertEqual(plain.findings, ())
            self.assertEqual([f.rule for f in enabled.findings], ["INT004"])
            self.assertEqual(enabled.exit_code, 0)
            self.assertEqual(dict(enabled.engine_status)["module-graph"], "completed")

    def test_target_not_executed(self):
        files = sources()
        files["src/app/service.py"] = b"raise RuntimeError('not executed')\n" + files["src/app/service.py"]
        self.assertEqual(len(intelligence(files)), 1)
