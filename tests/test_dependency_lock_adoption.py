"""Validate adopted locks and fail-closed lock grammar."""
from pathlib import Path
import tomllib
import unittest

from scripts.check_dependency_lock import validate_lock
from scripts.generate_dependency_lock import roots

DIGEST = "a" * 64
ROOT = Path(__file__).resolve().parents[1]


class DependencyLockAdoptionTest(unittest.TestCase):
    def test_committed_locks_match_project(self):
        with (ROOT / "pyproject.toml").open("rb") as stream:
            expected = roots(tomllib.load(stream))
        for version in ("3.11", "3.12", "3.13"):
            with self.subTest(version=version):
                path = ROOT / "requirements" / f"verification-py{version}-linux-x86_64.txt"
                pins = validate_lock(path.read_text(encoding="utf-8"), expected)
                self.assertGreaterEqual(len(pins), len(expected))

    def test_missing_hash_rejected(self):
        with self.assertRaises(ValueError):
            validate_lock("example==1.2", {"example": "1.2"})

    def test_duplicate_rejected(self):
        row = f"example==1.2 --hash=sha256:{DIGEST}"
        with self.assertRaises(ValueError):
            validate_lock(row + "\n" + row, {"example": "1.2"})

    def test_direct_pin_drift_rejected(self):
        with self.assertRaises(ValueError):
            validate_lock(f"example==1.2 --hash=sha256:{DIGEST}", {"example": "2.0"})

    def test_option_injection_rejected(self):
        row = f"example==1.2 --hash=sha256:{DIGEST}"
        with self.assertRaises(ValueError):
            validate_lock(row + "\n--extra-index-url https://example.com", {"example": "1.2"})

    def test_missing_direct_package_rejected(self):
        with self.assertRaises(ValueError):
            validate_lock(f"other==1.2 --hash=sha256:{DIGEST}", {"example": "1.2"})
