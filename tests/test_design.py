import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from codeaudit.cli import main
from tests.harness_helpers import analyze


class DesignTest(unittest.TestCase):
    def codes(self, source, path="src/app/domain/model.py"):
        return {f.rule for f in analyze(source, path, design_checks=True)}

    def test_opt_in(self):
        self.assertEqual(analyze("import fastapi", "domain/model.py"), [])

    def test_domain_framework(self):
        self.assertIn("ARC001", self.codes("import fastapi as api"))

    def test_application_outer_layer(self):
        self.assertIn("ARC001", self.codes("from ..infrastructure import db", "app/application/service.py"))

    def test_allowed_dependency(self):
        self.assertNotIn("ARC001", self.codes("from app.domain import model", "app/infrastructure/db.py"))

    def test_complexity(self):
        source = "def f(x):\n" + "\n".join("    if x: pass" for _ in range(11))
        self.assertIn("DES001", self.codes(source))

    def test_nested_scope(self):
        source = "def outer(x):\n    def inner():\n" + "\n".join("        if x: pass" for _ in range(11))
        findings = analyze(source, "app.py", True)
        self.assertEqual([f.line for f in findings if f.rule == "DES001"], [2])

    def test_long_function(self):
        source = "def f():\n" + "\n".join("    pass" for _ in range(81))
        self.assertIn("DES002", self.codes(source))

    def test_trivial_assertion(self):
        self.assertIn("TST001", self.codes("def test_x():\n    assert 1 == 1", "tests/test_x.py"))

    def test_empty_test(self):
        self.assertIn("TST002", self.codes("def test_x():\n    pass", "tests/test_x.py"))

    def test_behavioral_test(self):
        self.assertEqual(self.codes("def test_x():\n    assert result() == 1", "tests/test_x.py"), set())

    def test_helper_or_raises_not_empty(self):
        self.assertEqual(self.codes("def test_x():\n    with pytest.raises(ValueError):\n        f()", "tests/test_x.py"), set())

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_x.py"
            path.write_text("def test_x():\n    pass\n", encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main([tmp, "--design-checks", "--format", "json"])
            self.assertEqual(code, 1)
            self.assertIn("TST002", {f["rule"] for f in json.loads(out.getvalue())["findings"]})
