"""Exercise the review against real temporary Git snapshots and untrusted text."""
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from codeaudit.domain.models import Finding, Severity
from codeaudit.domain.ports import GitAuditError
from scripts.review_pull_request import Review, added_ranges, annotation, publish, review


class AnnotationTest(unittest.TestCase):
    def test_hunks_use_new_lines_only(self):
        patch_text = b"@@ -1,2 +0,0 @@\n@@ -8 +6 @@ name\n@@ -10,0 +9,2 @@\n"
        self.assertEqual(added_ranges(patch_text), [range(6, 7), range(9, 11)])

    def test_single_command_and_escaped_metadata(self):
        finding = Finding("EX", Severity.HIGH, "a,b:%0A.py", 4, "Example\n::error::", "a\rb")
        line = annotation(finding)
        self.assertIn("file=a%2Cb%3A%250A.py,line=4", line)
        self.assertEqual(len(line.splitlines()), 1)
        self.assertIn("Fix: a%0Db", line)

    def test_summary_limits_output_and_preserves_incomplete(self):
        items = tuple(Finding("EX", Severity.LOW, "a.py", i, "Example", "Fix")
                      for i in range(1, 14))
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "summary"
            output = StringIO()
            with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(path)), redirect_stdout(output):
                self.assertEqual(publish(Review(items, 1, True)), 2)
            self.assertEqual(output.getvalue().count("::notice "), 10)
            self.assertIn("findings: 13", path.read_text(encoding="utf-8"))

    def test_invalid_path_not_echoed(self):
        item = Finding("EX", Severity.LOW, "a\n::error::.py", 1, "Example", "Fix")
        with self.assertRaises(ValueError):
            annotation(item)


@unittest.skipUnless(shutil.which("git"), "Git required")
class SnapshotTest(unittest.TestCase):
    def git(self, *args):
        return subprocess.check_output(
            [shutil.which("git") or "git", "-c", "user.name=Fixture", "-c",
             "user.email=fixture@example.invalid", *args], cwd=self.root, timeout=20
        ).decode().strip()

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.git("init", "-q")
        self.file = self.root / "app.py"
        self.file.write_text("assert ready\nx = 0\n", encoding="utf-8")
        self.base = self.commit()

    def test_new_lines_only_and_ignored_worktree(self):
        self.file.write_text("assert ready\nassert valid\n", encoding="utf-8")
        head = self.commit()
        self.file.write_text("pass\n", encoding="utf-8")
        result = review(self.root, self.base, head)
        self.assertFalse(result.incomplete)
        self.assertEqual([(f.rule, f.line) for f in result.findings], [("REL002", 2)])
        self.assertIn("Fix:", annotation(result.findings[0]))
        with self.assertRaises(GitAuditError):
            review(self.root, head, head)

    def test_new_file_is_not_executed(self):
        (self.root / "new.py").write_text("raise RuntimeError()\nassert flag\n", encoding="utf-8")
        result = review(self.root, self.base, self.commit())
        self.assertEqual([(f.rule, f.path, f.line) for f in result.findings],
                         [("INT001", "new.py", 2), ("REL002", "new.py", 2)])

    def test_repeated_finding_emitted_once(self):
        self.file.write_text("assert ready\nassert valid\n", encoding="utf-8")
        head = self.commit()
        item = Finding("REL002", Severity.MEDIUM, "app.py", 2, "Example", "Fix")
        with patch("scripts.review_pull_request.audit_git") as audit:
            audit.return_value.base_commit = self.base
            audit.return_value.head_commit = head
            audit.return_value.findings = (item, item)
            audit.return_value.files_scanned = 1
            audit.return_value.errors = ()
            result = review(self.root, self.base, head)
        self.assertEqual(result.findings, (item,))

    def test_delete_only(self):
        self.file.unlink()
        self.assertEqual(review(self.root, self.base, self.commit()), Review((), 0, False))
