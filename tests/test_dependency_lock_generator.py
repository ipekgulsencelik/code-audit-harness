"""Synthetic report fixtures only; no package downloads in unit tests."""
from copy import deepcopy
from io import StringIO
from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest
from typing import Any

from scripts.generate_dependency_lock import main, render_lock, roots


DIGEST = "a" * 64


def wheel(name: str, version: str, requested: bool) -> dict[str, Any]:
    return {"metadata": {"name": name, "version": version}, "requested": requested,
            "is_direct": False, "is_yanked": False,
            "download_info": {"url": f"https://files.pythonhosted.org/packages/test/{name}-{version}-py3-none-any.whl",
                              "archive_info": {"hashes": {"sha256": DIGEST}}}}


class DependencyLockGeneratorTest(unittest.TestCase):
    def setUp(self):
        self.expected = {"example": "1.2"}
        self.report: dict[str, Any] = {"version": "1", "environment": {"implementation_name": "cpython",
                       "sys_platform": "linux", "platform_machine": "x86_64",
                       "python_version": "3.12"},
                       "install": [wheel("Example", "1.2", True), wheel("Zed", "2.0", False)]}

    def render(self):
        return render_lock(self.report, self.expected, "3.12")

    def test_exact_sorted_hashes(self):
        lines = self.render().splitlines()
        self.assertEqual(lines[1:], [f"example==1.2 --hash=sha256:{DIGEST}",
                                    f"zed==2.0 --hash=sha256:{DIGEST}"])

    def test_deterministic_order(self):
        initial = self.render()
        self.report["install"].reverse()
        self.assertEqual(self.render(), initial)

    def test_missing_hash(self):
        self.report["install"][0]["download_info"]["archive_info"]["hashes"] = {}
        with self.assertRaises(KeyError):
            self.render()

    def test_malformed_hash(self):
        self.report["install"][0]["download_info"]["archive_info"]["hashes"]["sha256"] = "not-a-digest"
        with self.assertRaises(ValueError):
            self.render()

    def test_untrusted_origin(self):
        for url in ("http://files.pythonhosted.org/packages/test/a.whl",
                    "https://example.com/packages/a.whl",
                    "https://files.pythonhosted.org/packages/a.tar.gz",
                    "https://files.pythonhosted.org/packages/a.whl?extra=1"):
            with self.subTest(url=url):
                candidate = deepcopy(self.report)
                candidate["install"][0]["download_info"]["url"] = url
                with self.assertRaises(ValueError):
                    render_lock(candidate, self.expected, "3.12")

    def test_wrong_platform(self):
        self.report["environment"]["platform_machine"] = "aarch64"
        with self.assertRaises(ValueError):
            self.render()

    def test_yanked_and_direct_url_rejected(self):
        for field in ("is_yanked", "is_direct"):
            with self.subTest(field=field):
                candidate = deepcopy(self.report)
                candidate["install"][0][field] = True
                with self.assertRaises(ValueError):
                    render_lock(candidate, self.expected, "3.12")

    def test_duplicate_canonical_name_rejected(self):
        self.report["install"].append(wheel("EXAMPLE", "1.2", False))
        with self.assertRaises(ValueError):
            self.render()

    def test_mismatched_root_version(self):
        self.expected["example"] = "9.9"
        with self.assertRaises(ValueError):
            self.render()

    def test_requirement_injection_rejected(self):
        self.report["install"][0]["metadata"]["name"] = "example\n--extra-index-url"
        with self.assertRaises(ValueError):
            self.render()

    def test_roots_from_project(self):
        project = {"project": {"optional-dependencies": {"verification": ["Example==1.2"]}}}
        self.assertEqual(roots(project), self.expected)

    def test_unpinned_direct_requirement_rejected(self):
        project = {"project": {"optional-dependencies": {"verification": ["example>=1.2"]}}}
        with self.assertRaises(ValueError):
            roots(project)

    def test_wheel_fragment_rejected_before_missing_digest(self):
        info = self.report["install"][0]["download_info"]
        info["url"] += "#fragment"
        del info["archive_info"]
        with self.assertRaisesRegex(ValueError, "Expected a PyPI-hosted wheel"):
            self.render()

    def test_metadata_version_must_be_numeric_text(self):
        for version in (1, "1.2rc1", None):
            with self.subTest(version=version):
                self.report["install"][0]["metadata"]["version"] = version
                with self.assertRaisesRegex(ValueError, "Invalid package version"):
                    self.render()

    def test_explicit_profile_takes_precedence_over_project(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / "pins.txt"
            profile.write_text("Zed==2.0\nExample==1.2\n", encoding="utf-8")
            argv = ["lock", "--project", str(Path(directory) / "missing.toml"),
                    "--roots-file", str(profile), "--roots"]
            with patch("sys.argv", argv), patch("sys.stdout", new_callable=StringIO) as output:
                self.assertEqual(main(), 0)
                self.assertEqual(output.getvalue(), "example==1.2\nzed==2.0\n")

    def test_oversized_profile_returns_generic_error_without_output(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / "pins.txt"
            profile.write_bytes(b"a==" + b"1" * 127_998)
            argv = ["lock", "--roots-file", str(profile), "--roots"]
            with (patch("sys.argv", argv), patch("sys.stdout", new_callable=StringIO) as output,
                  patch("sys.stderr", new_callable=StringIO) as error):
                self.assertEqual(main(), 2)
                self.assertEqual(output.getvalue(), "")
                self.assertEqual(error.getvalue(), "Dependency lock candidate evidence invalid.\n")
