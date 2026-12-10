import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from codeaudit.cli import main
from codeaudit.domain.models import Severity
from codeaudit.domain.limits import MAX_BYTES
from tests.harness_helpers import scan


class ScannerTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_clean(self):
        self.write("a.py", "print('hello')")
        report = scan(self.root)
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(report.risk_score, 0)

    def test_policy(self):
        self.write("a.py", "assert x")
        self.assertEqual(scan(self.root).exit_code, 0)
        self.assertEqual(scan(self.root, Severity.MEDIUM).exit_code, 1)

    def test_risk_cap(self):
        self.write("a.py", "eval(x)\nexec(x)\nimport os\nos.system(x)")
        self.assertEqual(scan(self.root).risk_score, 100)

    def test_test_presence(self):
        self.write("a.py", "x=1")
        self.assertEqual(scan(self.root, require_tests=True).exit_code, 1)
        self.write("tests/test_a.py", "def test_a():\n    assert 1 == 1")
        self.assertEqual(scan(self.root, require_tests=True).exit_code, 0)

    def test_no_files(self):
        self.assertEqual(scan(self.root).exit_code, 2)

    def test_missing_root(self):
        self.assertEqual(scan(self.root / "missing").exit_code, 2)

    def test_oversized(self):
        self.write("a.py", "x=1")
        self.write("b.py", "#" * (MAX_BYTES + 1))
        self.assertEqual(scan(self.root).exit_code, 2)

    def test_ignored(self):
        self.write(".venv/a.py", "eval(x)")
        self.write("a.py", "x=1")
        self.assertEqual(scan(self.root).files_scanned, 1)
        self.assertEqual(scan(self.root).exit_code, 0)

    def test_no_execution(self):
        self.write("a.py", f"from pathlib import Path\nPath({str(self.root / 'executed')!r}).touch()\nraise RuntimeError()")
        self.assertEqual(scan(self.root).exit_code, 0)
        self.assertFalse((self.root / "executed").exists())

    def test_invalid_encoding(self):
        (self.root / "a.py").write_bytes(b"# coding: madeup\n")
        self.assertEqual(scan(self.root).exit_code, 2)

    def test_symlink(self):
        path = self.write("a.py", "x=1")
        try:
            (self.root / "b.py").symlink_to(path)
        except OSError:
            self.skipTest("symlinks unavailable")
        self.assertEqual(scan(self.root).exit_code, 2)

    def test_json_and_exit(self):
        self.write("a.py", "eval(x)")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main([str(self.root), "--format", "json"])
        data = json.loads(output.getvalue())
        self.assertEqual(result, 1)
        self.assertEqual(data["status"], "fail")
        self.assertEqual(data["findings"][0]["rule"], "SEC001")
