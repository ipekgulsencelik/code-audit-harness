"""Validate adopted locks and fail-closed lock grammar."""
from pathlib import Path
import tomllib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from scripts.check_dependency_lock import selected_lock, validate_lock
from scripts.generate_dependency_lock import exact_roots, roots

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

    def test_inventory_limit_counts_only_pins(self):
        rows = [f"pkg{i}==1 --hash=sha256:{DIGEST}" for i in range(501)]
        expected = {"pkg0": "1"}
        content = "# generated\n\n" + "\n".join(rows[:500])
        self.assertEqual(len(validate_lock(content, expected)), 500)
        with self.assertRaisesRegex(ValueError, "oversized inventory"):
            validate_lock(content + "\n" + rows[500], expected)

    def test_empty_direct_requirements_rejected(self):
        with self.assertRaisesRegex(ValueError, "required direct pins"):
            validate_lock(f"example==1.2 --hash=sha256:{DIGEST}", {})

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

    def test_committed_build_lock_matches_profile(self):
        expected = exact_roots((ROOT / "requirements/build-roots.txt").read_text(encoding="utf-8").splitlines())
        path = ROOT / "requirements/build-py3.12-linux-x86_64.txt"
        pins = validate_lock(path.read_text(encoding="utf-8"), expected)
        self.assertGreaterEqual(len(pins), len(expected))

    def test_build_lock_selection(self):
        fake_sys = SimpleNamespace(version_info=SimpleNamespace(major=3, minor=12),
                                   platform="linux", implementation=SimpleNamespace(name="cpython"))
        with patch("scripts.check_dependency_lock.sys", fake_sys), patch(
                "scripts.check_dependency_lock.platform.machine", return_value="x86_64"):
            self.assertEqual(selected_lock("build"), Path("requirements/build-py3.12-linux-x86_64.txt"))

    def test_build_profile_rejects_unlocked_python(self):
        fake_sys = SimpleNamespace(version_info=SimpleNamespace(major=3, minor=11),
                                   platform="linux", implementation=SimpleNamespace(name="cpython"))
        with patch("scripts.check_dependency_lock.sys", fake_sys), patch(
                "scripts.check_dependency_lock.platform.machine", return_value="x86_64"):
            with self.assertRaises(ValueError):
                selected_lock("build")

    def test_build_profile_rejects_unlocked_architecture(self):
        fake_sys = SimpleNamespace(version_info=SimpleNamespace(major=3, minor=12),
                                   platform="linux", implementation=SimpleNamespace(name="cpython"))
        with patch("scripts.check_dependency_lock.sys", fake_sys), patch(
                "scripts.check_dependency_lock.platform.machine", return_value="aarch64"):
            with self.assertRaises(ValueError):
                selected_lock("build")

    def test_invalid_profile_rejected(self):
        with self.assertRaises(ValueError):
            selected_lock("../build")
