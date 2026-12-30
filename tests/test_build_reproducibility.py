"""Compare synthetic distribution bytes; never build or install in unit tests."""
from pathlib import Path
import tempfile
import unittest

from scripts.compare_builds import compare, inventory
from scripts.generate_dependency_lock import exact_roots


class BuildReproducibilityTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.first = Path(temporary.name) / "first"
        self.second = Path(temporary.name) / "second"
        for directory in (self.first, self.second):
            directory.mkdir()
            (directory / "example.whl").write_bytes(b"wheel")
            (directory / "example.tar.gz").write_bytes(b"source")

    def test_identical_bytes(self):
        report = compare(self.first, self.second)
        self.assertTrue(report["reproducible"])
        self.assertEqual(report["first"], report["second"])

    def test_different_bytes(self):
        (self.second / "example.tar.gz").write_bytes(b"changed")
        self.assertFalse(compare(self.first, self.second)["reproducible"])

    def test_different_filename(self):
        (self.second / "example.whl").rename(self.second / "other.whl")
        self.assertFalse(compare(self.first, self.second)["reproducible"])

    def test_missing_distribution(self):
        (self.second / "example.whl").unlink()
        with self.assertRaises(ValueError):
            compare(self.first, self.second)

    def test_two_wheels_rejected(self):
        (self.second / "example.tar.gz").rename(self.second / "other.whl")
        with self.assertRaisesRegex(ValueError, "exactly one wheel"):
            inventory(self.second)

    def test_two_source_distributions_rejected(self):
        (self.second / "example.whl").rename(self.second / "other.tar.gz")
        with self.assertRaisesRegex(ValueError, "exactly one wheel"):
            inventory(self.second)

    def test_unexpected_file(self):
        (self.second / "extra.txt").write_bytes(b"extra")
        with self.assertRaises(ValueError):
            inventory(self.second)

    def test_empty_distribution(self):
        (self.second / "example.whl").write_bytes(b"")
        with self.assertRaises(ValueError):
            inventory(self.second)

    def test_build_profile_exact_pins(self):
        self.assertEqual(exact_roots(["Build==1.3.0", "wheel==0.45.1"]),
                         {"build": "1.3.0", "wheel": "0.45.1"})

    def test_build_profile_rejects_duplicate_roots(self):
        with self.assertRaises(ValueError):
            exact_roots(["build==1.3.0", "BUILD==1.3.0"])

    def test_build_profile_rejects_options(self):
        with self.assertRaises(ValueError):
            exact_roots(["--index-url https://example.org"])
