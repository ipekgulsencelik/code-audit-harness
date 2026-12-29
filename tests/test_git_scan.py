import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.harness_helpers import scan_git


@unittest.skipUnless(shutil.which("git"), "Git required")
class GitScanTest(unittest.TestCase):
    def setUp(self):
        executable = shutil.which("git")
        if not executable:
            self.skipTest("Git unavailable")
            return
        self.git_executable = str(Path(executable).resolve())
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.git("init", "-q")
        self.git("config", "user.email", "audit@example.com")
        self.git("config", "user.name", "Audit Test")
        self.git("config", "commit.gpgsign", "false")
        (self.root / "old.py").write_text("eval(x)\n")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        return subprocess.check_output([self.git_executable, *args], cwd=self.root, text=True, shell=False)

    def commit(self, name, source):
        (self.root / name).write_text(source, encoding="utf-8")
        self.git("add", "--", name)
        self.git("commit", "-qm", "change")

    def test_changed_only(self):
        self.commit("new file.py", "print(42)\n")
        report = scan_git(self.root, self.base)
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(report.files_scanned, 1)
        self.assertEqual(report.base_commit, self.base)

    def test_committed_blob_not_worktree(self):
        self.commit("new.py", "eval(x)\n")
        (self.root / "new.py").write_text("print(42)\n")
        report = scan_git(self.root, self.base)
        self.assertEqual(report.exit_code, 1)
        self.assertEqual(report.findings[0].path, "new.py")

    def test_modified(self):
        self.commit("old.py", "exec(x)\n")
        self.assertEqual(scan_git(self.root, self.base).findings[0].rule, "SEC001")

    def test_no_changes(self):
        self.assertEqual(scan_git(self.root, self.base).exit_code, 2)

    def test_invalid_base(self):
        self.assertEqual(scan_git(self.root, "--help").exit_code, 2)

    def test_deletion_only(self):
        self.git("rm", "old.py")
        self.git("commit", "-qm", "delete")
        self.assertEqual(scan_git(self.root, self.base).exit_code, 2)

    def test_deletion_only_with_allow_no_python_changes(self):
        self.git("rm", "old.py")
        self.git("commit", "-qm", "delete")
        report = scan_git(self.root, self.base, allow_no_python_changes=True)
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(report.files_scanned, 0)

    def test_non_python_change_with_allow_no_python_changes(self):
        self.commit("notes.txt", "documentation")
        report = scan_git(self.root, self.base, allow_no_python_changes=True)
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(report.files_scanned, 0)

    def test_python_deletion_and_new_python_file(self):
        self.git("rm", "old.py")
        self.commit("new.py", "print(42)")
        report = scan_git(self.root, self.base, allow_no_python_changes=True)
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(report.files_scanned, 1)
