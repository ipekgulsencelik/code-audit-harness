"""Snapshot mode keeps blocking findings when some input cannot be read."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from codeaudit.cli import main
from codeaudit.domain.limits import MAX_BYTES
from codeaudit.domain.models import Severity
from tests.harness_helpers import verify


class PartialSnapshotTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "project"
        (self.root / "src" / "app").mkdir(parents=True)
        (self.root / "src" / "app" / "a.py").write_text("eval(data)\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def link_outside_directory(self):
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        try:
            (self.root / "linked").symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("Symbolic links unavailable")

    def test_symlink_keeps_blocking_finding(self):
        self.link_outside_directory()
        report = verify(self.root, Severity.HIGH, False, ())
        self.assertEqual(report.exit_code, 1)
        self.assertIn("SEC001", {f.rule for f in report.findings})
        self.assertTrue(any("linked: symbolic-link directory skipped" in e for e in report.errors))
        self.assertEqual(dict(report.engine_status)["builtin"], "incomplete")

    def test_oversized_file_keeps_blocking_finding(self):
        (self.root / "big.py").write_bytes(b"#" * (MAX_BYTES + 1))
        report = verify(self.root, Severity.HIGH, False, ())
        self.assertEqual(report.exit_code, 1)
        self.assertIn("SEC001", {f.rule for f in report.findings})
        self.assertTrue(any("big.py: file exceeds" in e for e in report.errors))

    def test_unreadable_input_without_blocking_finding_is_incomplete(self):
        (self.root / "src" / "app" / "a.py").write_text("x = 1\n", encoding="utf-8")
        self.link_outside_directory()
        report = verify(self.root, Severity.HIGH, False, ())
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(report.files_scanned, 1)

    def test_graph_policy_cli_fails_and_marks_graph_incomplete(self):
        self.link_outside_directory()
        policy = self.root / "policy.json"
        policy.write_text('{"package":"app","source_root":"src"}', encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main([str(self.root), "--graph-policy", str(policy), "--format", "json"])
        document = json.loads(output.getvalue())
        self.assertEqual(result, 1)
        self.assertEqual(document["status"], "fail")
        self.assertIn("SEC001", {f["rule"] for f in document["findings"]})
        self.assertEqual(document["engine_status"]["module-graph"], "incomplete")

    def test_only_unreadable_input_is_incomplete(self):
        (self.root / "src" / "app" / "a.py").unlink()
        self.link_outside_directory()
        report = verify(self.root, Severity.HIGH, False, ())
        self.assertEqual(report.exit_code, 2)
        self.assertIn("linked: symbolic-link directory skipped", report.errors[0])


if __name__ == "__main__":
    unittest.main()
