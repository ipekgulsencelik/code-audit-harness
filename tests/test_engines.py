import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from codeaudit.application.verification import EngineRegistry

from codeaudit.domain.ports import EngineError
from tests.harness_helpers import parse, verify
from codeaudit.domain.models import Severity
from codeaudit.presentation.sarif import to_sarif


class EngineTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "a.py").write_text("print(missing)\n", encoding="utf-8")

    def test_parse_ruff(self):
        payload = [{"code": "F821", "filename": "source/a.py",
                    "location": {"row": 1}, "message": "secret string"}]
        result = parse("ruff", json.dumps(payload), self.root, {"a.py"})
        self.assertEqual(result[0].rule, "RUFF-F821")
        self.assertEqual(result[0].severity, Severity.HIGH)
        self.assertNotIn("secret string", repr(result))

    def test_bandit_errors(self):
        with self.assertRaises(EngineError):
            parse("bandit", '{"errors":[{}],"results":[]}', self.root, {"a.py"})

    def test_outside_path(self):
        payload = [{"code": "F821", "filename": "../a.py", "location": {"row": 1}}]
        with self.assertRaises(ValueError):
            parse("ruff", json.dumps(payload), self.root, {"a.py"})

    def test_missing_engine_is_incomplete(self):
        engine = Mock()
        engine.name = "ruff"
        engine.analyze.side_effect = EngineError("missing")
        report = verify(self.root, Severity.HIGH, False, ("ruff",), registry=EngineRegistry((engine,)))
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(dict(report.engine_status)["ruff"], "incomplete")

    def test_snapshot_excludes_config(self):
        (self.root / "ruff.toml").write_text("bad config", encoding="utf-8")
        def inspect(context):
            self.assertFalse((context.cwd / "source" / "ruff.toml").exists())
            self.assertEqual(context.files, {"a.py"})
            return ()
        engine = Mock()
        engine.name = "ruff"
        engine.analyze.side_effect = inspect
        report = verify(self.root, Severity.HIGH, False, ("ruff",), registry=EngineRegistry((engine,)))
        self.assertEqual(report.exit_code, 0)

    @unittest.skipUnless(importlib.util.find_spec("ruff") and importlib.util.find_spec("bandit"),
                         "Install verification extras for real integration tests")
    def test_real_engines(self):
        (self.root / "a.py").write_text(
            "import subprocess\nsubprocess.run('echo hello', shell=True)\nprint(missing)\n",
            encoding="utf-8")
        (self.root / "ruff.toml").write_text("invalid config", encoding="utf-8")
        report = verify(self.root, Severity.HIGH, False, ("ruff", "bandit"))
        self.assertFalse(report.errors, report.errors)
        self.assertEqual(report.exit_code, 1)
        codes = {finding.rule for finding in report.findings}
        self.assertIn("RUFF-F821", codes)
        self.assertTrue(any(code.startswith("BANDIT-") for code in codes))
        self.assertEqual(dict(report.engine_status),
                         {"builtin": "completed", "ruff": "completed", "bandit": "completed"})
        rules = to_sarif(report)["runs"][0]["tool"]["driver"]["rules"]
        self.assertIn("RUFF-F821", {rule["id"] for rule in rules})
