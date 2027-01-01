"""Real Linux filesystem staging tests; no Docker or source execution."""
from dataclasses import replace
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.bundle_materialization import (
    MaterializationError, _read_file, _write_file, prepare_bundles, verify_prepared,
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

    def staged_file_stat(self, **overrides):
        fields = {"st_mode": stat.S_IFREG | 0o400, "st_uid": os.getuid(),
                  "st_nlink": 1, "st_dev": 11, "st_ino": 22, "st_size": 3,
                  "st_mtime_ns": 100, "st_ctime_ns": 200, "st_atime_ns": 300}
        return Mock(**{**fields, **overrides})

    def test_unverified_open_metadata_rejects_before_read(self):
        prior = self.staged_file_stat()
        changes = (("st_mode", stat.S_IFIFO | 0o400), ("st_uid", os.getuid() + 1),
                   ("st_nlink", 2), ("st_dev", 12), ("st_ino", 23),
                   ("st_mode", stat.S_IFREG | 0o600), ("st_size", 4))
        for key, value in changes:
            with self.subTest(key=key, value=value), patch(MODULE + ".os.stat", return_value=prior), patch(
                    MODULE + ".os.open", return_value=42), patch(
                    MODULE + ".os.fstat", return_value=self.staged_file_stat(**{key: value})), patch(
                    MODULE + ".os.fdopen") as opened:
                stream = opened.return_value.__enter__.return_value
                with self.assertRaisesRegex(MaterializationError, "Staged file metadata unverified"):
                    _read_file(7, "fixture.py", b"abc", 11)
                stream.read.assert_not_called()
                opened.return_value.__exit__.assert_called_once()

    def test_readback_accepts_atime_change_and_keeps_read_bound(self):
        before = self.staged_file_stat()
        after = self.staged_file_stat(st_atime_ns=301)
        with patch(MODULE + ".os.stat", return_value=before), patch(
                MODULE + ".os.open", return_value=42), patch(
                MODULE + ".os.fstat", side_effect=(before, after)), patch(
                MODULE + ".os.fdopen") as opened:
            stream = opened.return_value.__enter__.return_value
            stream.read.return_value = b"abc"
            self.assertEqual(_read_file(7, "fixture.py", b"abc", 11), b"abc")
            stream.read.assert_called_once_with(4)
            opened.return_value.__exit__.assert_called_once()

    def test_readback_rejects_stable_metadata_changes(self):
        before = self.staged_file_stat()
        changes = (("st_mtime_ns", 101), ("st_ctime_ns", 201), ("st_size", 4),
                   ("st_nlink", 2), ("st_mode", stat.S_IFREG | 0o600), ("st_uid", os.getuid() + 1))
        for key, value in changes:
            after = self.staged_file_stat(**{key: value})
            with self.subTest(key=key), patch(MODULE + ".os.stat", return_value=before), patch(
                    MODULE + ".os.open", return_value=42), patch(
                    MODULE + ".os.fstat", side_effect=(before, after)), patch(
                    MODULE + ".os.fdopen") as opened:
                stream = opened.return_value.__enter__.return_value
                stream.read.return_value = b"abc"
                with self.assertRaisesRegex(MaterializationError, "Staged file content or metadata changed"):
                    _read_file(7, "fixture.py", b"abc", 11)
                stream.read.assert_called_once_with(4)
                opened.return_value.__exit__.assert_called_once()

    def test_cleanup_on_caller_exception(self):
        root: Path | None = None
        with self.assertRaisesRegex(RuntimeError, "fixture"):
            with self.prepare() as staged:
                root = staged.root
                raise RuntimeError("fixture")
        self.assertIsNotNone(root)
        if root is not None:
            self.assertFalse(root.exists())

    def test_target_then_suite_writes_verified_before_yield(self):
        with patch(MODULE + "._write_file", wraps=_write_file) as writer, patch(
                MODULE + ".verify_prepared", wraps=verify_prepared) as verifier:
            with self.prepare() as staged:
                self.assertEqual([call.args[1] for call in writer.call_args_list],
                                 ["main.py", "__init__.py", "test_main.py"])
                verifier.assert_called_once_with(staged, self.request, self.target, self.suite)
                self.assertTrue(staged.suite.joinpath("test_main.py").is_file())

    def test_partial_stage_write_failure_never_verifies_or_yields(self):
        for failing_name in ("__init__.py", "test_main.py"):
            with self.subTest(failing_name=failing_name):
                temporary = tempfile.TemporaryDirectory()
                self.addCleanup(temporary.cleanup)
                root = Path(temporary.name)
                failure = OSError("injected write failure")

                def write(parent, name, data):
                    if name == failing_name:
                        raise failure
                    _write_file(parent, name, data)

                with patch(MODULE + ".tempfile.TemporaryDirectory", return_value=temporary), patch(
                        MODULE + "._write_file", side_effect=write), patch(
                        MODULE + ".verify_prepared") as verifier:
                    with self.assertRaisesRegex(MaterializationError, "Bundle preparation unavailable") as error:
                        with self.prepare():
                            self.fail("Partial bundle yielded")
                    self.assertIs(error.exception.__cause__, failure)
                    verifier.assert_not_called()
                self.assertFalse(root.exists())

    def test_non_linux_rejected_before_creating_files(self):
        with patch(MODULE + ".sys.platform", "win32"), patch(MODULE + ".tempfile.TemporaryDirectory") as factory:
            with self.assertRaises(MaterializationError), self.prepare():
                self.fail("Non-Linux staging permitted")
            factory.assert_not_called()
