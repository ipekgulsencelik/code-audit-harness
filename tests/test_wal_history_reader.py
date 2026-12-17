"""Linux history collection tests on private disposable directories."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from codeaudit.infrastructure.wal_history_reader import read_timeline_history


@unittest.skipUnless(sys.platform == "linux", "Linux history reader required")
class WalHistoryReaderTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / "00000007.history"
        self.raw = b"1\t0/100\n4\t1/200\n"
        self.path.write_bytes(self.raw)
        self.path.chmod(0o600)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.fd)

    def read(self) -> bytes | None:
        return read_timeline_history(self.fd, child=7, owner_uid=os.getuid())

    def test_exact_bytes_and_descriptor_retained(self) -> None:
        self.assertEqual(self.read(), self.raw)
        self.assertEqual(self.read(), self.raw)

    def test_missing_and_wrong_timeline_denied(self) -> None:
        self.assertIsNone(read_timeline_history(self.fd, child=8, owner_uid=os.getuid()))
        self.path.unlink()
        self.assertIsNone(self.read())

    def test_symlink_denied(self) -> None:
        self.path.unlink()
        target = self.root / "other"
        target.write_bytes(self.raw)
        self.path.symlink_to(target)
        self.assertIsNone(self.read())

    def test_hardlink_denied(self) -> None:
        os.link(self.path, self.root / "other")
        self.assertIsNone(self.read())

    def test_fifo_denied(self) -> None:
        self.path.unlink()
        os.mkfifo(self.path)
        self.assertIsNone(self.read())

    def test_unsafe_permissions_denied(self) -> None:
        self.path.chmod(0o620)
        self.assertIsNone(self.read())
        self.path.chmod(0o600)
        self.root.chmod(0o770)
        self.assertIsNone(self.read())

    def test_empty_and_oversized_denied(self) -> None:
        for raw in (b"", b"x" * 65537):
            with self.subTest(size=len(raw)):
                self.path.write_bytes(raw)
                self.assertIsNone(self.read())

    def test_wrong_owner_and_invalid_child_denied(self) -> None:
        self.assertIsNone(read_timeline_history(self.fd, child=7, owner_uid=os.getuid() + 1))
        for child in (0, 1, 2**32):
            with self.subTest(child=child):
                self.assertIsNone(read_timeline_history(self.fd, child=child, owner_uid=os.getuid()))

    def test_non_directory_descriptor_denied(self) -> None:
        fd = os.open(self.path, os.O_RDONLY)
        try:
            self.assertIsNone(read_timeline_history(fd, child=7, owner_uid=os.getuid()))
        finally:
            os.close(fd)

    def test_replacement_during_read_denied(self) -> None:
        replacement = self.root / "replacement"
        replacement.write_bytes(self.raw)
        replacement.chmod(0o600)

        def replace_on_read(fd: int) -> bytes:
            replacement.replace(self.path)
            return os.read(fd, 65537)

        with patch("codeaudit.infrastructure.wal_history_reader._read_bounded", replace_on_read):
            self.assertIsNone(self.read())
