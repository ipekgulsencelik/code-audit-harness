"""Real Linux filesystem staging tests; no Docker or source execution."""
from dataclasses import replace
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.bundle_materialization import (
    MaterializationError, prepare_bundles, verify_prepared,
)

IMAGE = "docker.io/library/python@sha256:" + "a" * 64
MODULE = "codeaudit.infrastructure.bundle_materialization"


@unittest.skipUnless(sys.platform == "linux", "Linux descriptor-relative staging required")
class BundleMaterializationTest(unittest.TestCase):
    def setUp(self):
        self.target = TargetBundle((SourceFile("pkg/main.py", b"raise RuntimeError('not executed')\n"),
                                    SourceFile("pkg/__init__.py", b"")))
        self.suite = TestSuiteBundle((SourceFile("test_main.py", b"# fixture\n"),), ("case.one",))
        self.request = IsolatedTestRequest(SandboxPolicy(IMAGE), target_digest(self.target),
                                           suite_digest(self.suite), 1)

    def prepare(self):
        return prepare_bundles(self.request, self.target, self.suite)

    def test_private_separate_exact_bytes_and_cleanup(self):
        with self.prepare() as staged:
            root = staged.root
            self.assertNotEqual(staged.target, staged.suite)
            for directory in (root, staged.target, staged.suite, staged.target / "pkg"):
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            for directory, bundle in ((staged.target, self.target), (staged.suite, self.suite)):
                for source in bundle.files:
                    file = directory / source.path
                    self.assertEqual(file.read_bytes(), source.data)
                    self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o400)
                    self.assertEqual(file.stat().st_nlink, 1)
            verify_prepared(staged, self.request, self.target, self.suite)
        self.assertFalse(root.exists())

    def test_mismatched_request_never_creates_directory(self):
        request = replace(self.request, suite_digest="sha256:" + "b" * 64)
        with patch(MODULE + ".tempfile.TemporaryDirectory") as factory:
            with self.assertRaises(MaterializationError), prepare_bundles(request, self.target, self.suite):
                self.fail("Mismatched bundle prepared")
            factory.assert_not_called()

    def test_tampered_bytes_even_with_same_length_rejected(self):
        with self.prepare() as staged:
            file = staged.suite / "test_main.py"
            file.chmod(0o600)
            file.write_bytes(b"# changed\n")
            file.chmod(0o400)
            with self.assertRaises(MaterializationError):
                verify_prepared(staged, self.request, self.target, self.suite)

    def test_unexpected_files_and_directories_rejected(self):
        for name, directory in (("extra.txt", False), ("empty", True)):
            with self.subTest(name=name), self.prepare() as staged:
                path = staged.target / name
                if directory:
                    path.mkdir()
                else:
                    path.write_bytes(b"")
                with self.assertRaises(MaterializationError):
                    verify_prepared(staged, self.request, self.target, self.suite)

    def test_unexpected_root_entry_rejected(self):
        with self.prepare() as staged:
            (staged.root / "extra").mkdir()
            with self.assertRaises(MaterializationError):
                verify_prepared(staged, self.request, self.target, self.suite)

    def test_missing_file_rejected(self):
        with self.prepare() as staged:
            (staged.target / "pkg" / "__init__.py").unlink()
            with self.assertRaises(MaterializationError):
                verify_prepared(staged, self.request, self.target, self.suite)

    def test_file_symlink_rejected_without_touching_external_file(self):
        with tempfile.TemporaryDirectory() as directory, self.prepare() as staged:
            outside = Path(directory) / "outside.py"
            outside.write_bytes(b"# fixture\n")
            file = staged.suite / "test_main.py"
            file.unlink()
            file.symlink_to(outside)
            with self.assertRaises(MaterializationError):
                verify_prepared(staged, self.request, self.target, self.suite)
            self.assertEqual(outside.read_bytes(), b"# fixture\n")

    def test_directory_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as directory, self.prepare() as staged:
            package = staged.target / "pkg"
            package.rename(staged.root / "original")
            package.symlink_to(Path(directory), target_is_directory=True)
            # Remove the unrelated extra entry so the symlink itself is tested.
            for file in (staged.root / "original").iterdir():
                file.unlink()
            (staged.root / "original").rmdir()
            with self.assertRaises(MaterializationError):
                verify_prepared(staged, self.request, self.target, self.suite)

    def test_hardlink_rejected(self):
        with tempfile.TemporaryDirectory() as directory, self.prepare() as staged:
            os.link(staged.suite / "test_main.py", Path(directory) / "alias.py")
            with self.assertRaises(MaterializationError):
                verify_prepared(staged, self.request, self.target, self.suite)

    def test_fifo_rejected_before_read(self):
        with self.prepare() as staged:
            file = staged.suite / "test_main.py"
            file.unlink()
            os.mkfifo(file, 0o400)
            with self.assertRaises(MaterializationError):
                verify_prepared(staged, self.request, self.target, self.suite)

    def test_permissions_drift_rejected(self):
        for name, mode in (("target", 0o755), ("suite/test_main.py", 0o600)):
            with self.subTest(name=name), self.prepare() as staged:
                (staged.root / name).chmod(mode)
                with self.assertRaises(MaterializationError):
                    verify_prepared(staged, self.request, self.target, self.suite)

    def test_cleanup_on_caller_exception(self):
        root: Path | None = None
        with self.assertRaisesRegex(RuntimeError, "fixture"):
            with self.prepare() as staged:
                root = staged.root
                raise RuntimeError("fixture")
        self.assertIsNotNone(root)
        if root is not None:
            self.assertFalse(root.exists())

    def test_non_linux_rejected_before_creating_files(self):
        with patch(MODULE + ".sys.platform", "win32"), patch(MODULE + ".tempfile.TemporaryDirectory") as factory:
            with self.assertRaises(MaterializationError), self.prepare():
                self.fail("Non-Linux staging permitted")
            factory.assert_not_called()
