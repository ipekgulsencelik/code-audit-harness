"""Synthetic report fixtures only; no package downloads in unit tests."""
from copy import deepcopy
import unittest
from typing import Any

from scripts.generate_dependency_lock import render_lock, roots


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
