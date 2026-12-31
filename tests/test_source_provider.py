import tempfile
from pathlib import Path
import unittest
from typing import Any, cast
from unittest.mock import patch

from codeaudit.application.source_audit import audit_sources
from codeaudit.domain.limits import MAX_BYTES
from codeaudit.domain.models import Severity
from codeaudit.domain.ports import SourceError, SourceFile, EngineError
from codeaudit.infrastructure.snapshot import snapshot
from codeaudit.infrastructure.source_provider import FilesystemSourceProvider
from tests.harness_helpers import scan


class MemorySource:
    def __init__(self, entries):
        self._entries = entries

    def entries(self):
        yield from self._entries


class SourceProviderTest(unittest.TestCase):
    def test_in_memory_audit(self):
        report = audit_sources(MemorySource([SourceFile("a.py", b"eval(x)")]))
        self.assertEqual(report.exit_code, 1)
        self.assertEqual(report.findings[0].rule, "SEC001")

    def test_partial_error_is_incomplete(self):
        report = audit_sources(MemorySource([SourceFile("a.py", b"x=1"), SourceError("read failed")]))
        self.assertEqual(report.files_scanned, 1)
        self.assertEqual(report.exit_code, 2)

    def test_duplicate_source_is_incomplete(self):
        report = audit_sources(MemorySource([SourceFile("a.py", b"x=1")] * 2))
        self.assertEqual(report.files_scanned, 1)
        self.assertEqual(report.exit_code, 2)

    def test_invalid_path_and_size(self):
        for entry in (SourceFile("../a.py", b"x=1"), SourceFile("/a.py", b"x=1"),
                      SourceFile("a.py", b"#" * (MAX_BYTES + 1))):
            with self.subTest(path=entry.path):
                self.assertEqual(audit_sources(MemorySource([entry])).exit_code, 2)

    def test_provider_failure(self):
        class BrokenSource:
            def entries(self):
                raise OSError("unavailable")
        self.assertEqual(audit_sources(BrokenSource()).exit_code, 2)

    def test_design_checks_and_policy(self):
        provider = MemorySource([SourceFile("test_a.py", b"def test_a():\n    pass")])
        report = audit_sources(provider, Severity.HIGH, True, True)
        self.assertEqual(report.exit_code, 1)
        self.assertEqual([f.rule for f in report.findings], ["TST002"])

    def test_legacy_injection(self):
        report = scan(Path("unused"), provider=MemorySource([SourceFile("a.py", b"x=1")]))
        self.assertEqual(report.exit_code, 0)

    def test_snapshot_and_scan_share_exclusions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "source"
            dest = Path(tmp) / "copy"
            root.mkdir()
            dest.mkdir()
            (root / "a.py").write_bytes(b"x=1")
            (root / ".venv").mkdir()
            (root / ".venv" / "b.py").write_bytes(b"eval(x)")
            self.assertEqual(snapshot(root, dest), {"a.py"})
            self.assertEqual(scan(root).files_scanned, 1)
            self.assertEqual((dest / "a.py").read_bytes(), b"x=1")

    def test_filesystem_size_boundary_and_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exact = b"#" * MAX_BYTES
            (root / "c.py").write_bytes(b"x=1")
            (root / "b.py").write_bytes(exact + b"x")
            (root / "a.py").write_bytes(exact)
            (root / "ignored.txt").write_bytes(b"not Python")
            self.assertEqual(list(FilesystemSourceProvider(root).entries()), [
                SourceFile("a.py", exact),
                SourceError(f"b.py: file exceeds {MAX_BYTES} byte limit."),
                SourceFile("c.py", b"x=1"),
            ])

    def test_filesystem_growth_after_stat_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "growth.py").write_bytes(b"x=1")
            with patch.object(Path, "open") as opened:
                read = opened.return_value.__enter__.return_value.read
                read.return_value = b"#" * (MAX_BYTES + 1)
                self.assertEqual(list(FilesystemSourceProvider(root).entries()), [
                    SourceError(f"growth.py: file exceeds {MAX_BYTES} byte limit."),
                ])
                read.assert_called_once_with(MAX_BYTES + 1)

    def test_filesystem_read_error_is_normalized(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "private.py").write_bytes(b"x=1")
            with patch.object(Path, "open", side_effect=PermissionError("private detail")):
                self.assertEqual(list(FilesystemSourceProvider(root).entries()), [
                    SourceError("private.py: unable to analyze (PermissionError)."),
                ])

    def test_snapshot_missing_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(EngineError):
                snapshot(Path(tmp) / "missing", Path(tmp) / "copy")

    def test_invalid_path_type_is_incomplete(self):
        report = audit_sources(MemorySource([SourceFile(cast(Any, None), b"x=1")]))
        self.assertEqual(report.exit_code, 2)

    def test_invalid_error_record_is_incomplete(self):
        report = audit_sources(MemorySource([SourceFile("a.py", b"x=1"), SourceError(cast(Any, None))]))
        self.assertEqual(report.exit_code, 2)
        self.assertIsInstance(report.errors[0], str)
