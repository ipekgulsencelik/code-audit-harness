"""Check deterministic packaging with synthetic archives; no extraction to disk."""
import gzip
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from scripts.normalize_sdist import normalize


class NormalizeSdistTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.a = self.root / "a.tar.gz"
        self.b = self.root / "b.tar.gz"
        self.first = self.root / "first.tar.gz"
        self.second = self.root / "second.tar.gz"

    def archive(self, path, rows, timestamp):
        with path.open("wb") as output:
            with gzip.GzipFile(filename=path.name, fileobj=output, mode="wb",
                               mtime=timestamp) as compressed:
                with tarfile.open(fileobj=compressed, mode="w") as archive:
                    for name, data, kind in rows:
                        info = tarfile.TarInfo(name)
                        info.type = kind
                        info.mtime = timestamp
                        info.uid = timestamp
                        info.gid = timestamp
                        info.mode = 0o755 if kind == tarfile.DIRTYPE else 0o644
                        if kind == tarfile.REGTYPE:
                            info.size = len(data)
                            archive.addfile(info, io.BytesIO(data))
                        else:
                            archive.addfile(info)

    def test_equal_payload_with_different_order_and_metadata(self):
        rows = [("pkg", b"", tarfile.DIRTYPE),
                ("pkg/a.py", b"print(1)\n", tarfile.REGTYPE),
                ("pkg/PKG-INFO", b"Name: pkg\n", tarfile.REGTYPE)]
        self.archive(self.a, rows, 10)
        self.archive(self.b, list(reversed(rows)), 20)
        normalize(self.a, self.first, 100)
        normalize(self.b, self.second, 100)
        self.assertEqual(self.first.read_bytes(), self.second.read_bytes())
        with tarfile.open(self.first, "r:gz") as result:
            for member in result.getmembers():
                self.assertEqual((member.uid, member.gid, member.mtime), (0, 0, 100))
                self.assertEqual(member.mode, 0o755 if member.isdir() else 0o644)
            stream = result.extractfile("pkg/a.py")
            self.assertIsNotNone(stream)
            if stream is not None:
                with stream:
                    self.assertEqual(stream.read(), b"print(1)\n")

    def test_changed_payload_changes_archive(self):
        self.archive(self.a, [("pkg/a.py", b"a", tarfile.REGTYPE)], 10)
        self.archive(self.b, [("pkg/a.py", b"b", tarfile.REGTYPE)], 20)
        normalize(self.a, self.first, 100)
        normalize(self.b, self.second, 100)
        self.assertNotEqual(self.first.read_bytes(), self.second.read_bytes())

    def test_member_limit_includes_directories(self):
        rows = [("pkg", b"", tarfile.DIRTYPE), ("pkg/a", b"a", tarfile.REGTYPE)]
        self.archive(self.a, rows, 10)
        with patch("scripts.normalize_sdist.MAX_MEMBERS", 2):
            normalize(self.a, self.first, 100)
        with patch("scripts.normalize_sdist.MAX_MEMBERS", 1):
            with self.assertRaisesRegex(ValueError, "Invalid source distribution member"):
                normalize(self.a, self.second, 100)
        self.assertFalse(self.second.exists())

    def test_reject_noncanonical_name(self):
        self.archive(self.a, [("pkg//a.py", b"a", tarfile.REGTYPE)], 10)
        with self.assertRaisesRegex(ValueError, "Invalid source distribution member"):
            normalize(self.a, self.first, 100)
        self.assertFalse(self.first.exists())

    def test_reject_special_permission_bits(self):
        with tarfile.open(self.a, "w:gz") as archive:
            info = tarfile.TarInfo("pkg/a")
            info.mode = 0o4755
            archive.addfile(info)
        with self.assertRaisesRegex(ValueError, "Invalid source distribution member"):
            normalize(self.a, self.first, 100)
        self.assertFalse(self.first.exists())

    def test_reject_traversal(self):
        self.archive(self.a, [("pkg/../escape.py", b"a", tarfile.REGTYPE)], 10)
        with self.assertRaises(ValueError):
            normalize(self.a, self.first, 100)

    def test_reject_symlink(self):
        self.archive(self.a, [("pkg/link", b"", tarfile.SYMTYPE)], 10)
        with self.assertRaises(ValueError):
            normalize(self.a, self.first, 100)

    def test_reject_duplicate(self):
        self.archive(self.a, [("pkg/a", b"a", tarfile.REGTYPE)] * 2, 10)
        with self.assertRaises(ValueError):
            normalize(self.a, self.first, 100)

    def test_reject_multiple_roots(self):
        self.archive(self.a, [("pkg/a", b"a", tarfile.REGTYPE),
                              ("other/b", b"b", tarfile.REGTYPE)], 10)
        with self.assertRaises(ValueError):
            normalize(self.a, self.first, 100)

    def test_never_overwrite_destination(self):
        self.archive(self.a, [("pkg/a", b"a", tarfile.REGTYPE)], 10)
        self.first.write_bytes(b"original")
        with self.assertRaises(FileExistsError):
            normalize(self.a, self.first, 100)
        self.assertEqual(self.first.read_bytes(), b"original")

    def test_reject_unknown_metadata(self):
        with tarfile.open(self.a, "w:gz", format=tarfile.PAX_FORMAT) as archive:
            info = tarfile.TarInfo("pkg/a")
            info.size = 1
            info.pax_headers = {"SCHILY.xattr.user.fixture": "value"}
            archive.addfile(info, io.BytesIO(b"a"))
        with self.assertRaises(ValueError):
            normalize(self.a, self.first, 100)

    def test_reject_invalid_epoch(self):
        self.archive(self.a, [("pkg/a", b"a", tarfile.REGTYPE)], 10)
        for epoch in (-1, 4294967296, True):
            with self.subTest(epoch=epoch), self.assertRaises(ValueError):
                normalize(self.a, self.first, epoch)
