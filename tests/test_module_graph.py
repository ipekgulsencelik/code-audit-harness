import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from codeaudit.cli import main
from tests.harness_helpers import verify
from codeaudit.domain.models import Severity
from codeaudit.domain.module_graph import GraphPolicy, cyclic_components
from codeaudit.infrastructure.graph_policy import load_policy


class GraphTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.policy = GraphPolicy("app", "src", (("app.domain", "app.infrastructure"),))

    def write(self, name, source):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        return path

    def report(self):
        return verify(self.root, Severity.HIGH, False, (), graph_policy=self.policy)

    def test_missing_module(self):
        self.write("src/app/domain/a.py", "import app.ghost\n")
        report = self.report()
        self.assertEqual(report.exit_code, 1)
        self.assertIn("MOD001", {f.rule for f in report.findings})

    def test_external_not_assumed_missing(self):
        self.write("src/app/domain/a.py", "import external_library\n")
        self.assertEqual(self.report().exit_code, 0)

    def test_relative_forbidden(self):
        self.write("src/app/domain/a.py", "from ..infrastructure import b\n")
        self.write("src/app/infrastructure/b.py", "x = 1\n")
        self.assertIn("ARC002", {f.rule for f in self.report().findings})

    def test_attribute_not_assumed_module(self):
        self.write("src/app/a.py", "from app.b import value\n")
        self.write("src/app/b.py", "value = 1\n")
        self.assertEqual(self.report().exit_code, 0)

    def test_cycle(self):
        self.write("src/app/a.py", "from app import b\n")
        self.write("src/app/b.py", "from app import a\n")
        findings = self.report().findings
        self.assertEqual([f.rule for f in findings], ["ARC003"])

    def test_scc(self):
        self.assertEqual(cyclic_components({"a": {"b"}, "b": {"a"}, "c": {"b"}}), [("a", "b")])

    def test_bad_layout(self):
        self.write("other.py", "x = 1\n")
        self.assertEqual(self.report().exit_code, 2)

    def test_invalid_relative(self):
        self.write("src/app/a.py", "from .. import x\n")
        self.assertIn("MOD001", {f.rule for f in self.report().findings})

    def test_policy_validation(self):
        path = self.write("policy.json", '{"package":"app","source_root":"../bad"}')
        with self.assertRaises(ValueError):
            load_policy(path)

    def test_policy_cli(self):
        path = self.write("policy.json", '{"package":"app","source_root":"src"}')
        self.write("src/app/a.py", "import app.ghost\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main([str(self.root), "--graph-policy", str(path), "--format", "json"])
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(output.getvalue())["engine_status"]["module-graph"], "completed")

    def test_invalid_policy_cli(self):
        path = self.write("policy.json", "{}")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main([str(self.root), "--graph-policy", str(path), "--format", "json"])
        self.assertEqual(result, 2)

    def test_no_execution(self):
        self.write("src/app/a.py", "raise RuntimeError('not executed')\n")
        self.assertEqual(self.report().exit_code, 0)
