"""Integration tests use synthetic commits in disposable local Git repositories."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tests import benchmark_historical_fixes as historical
from tests import benchmark_historical_sources as sources


@unittest.skipUnless(shutil.which("git"), "Git executable required for local object tests")
class HistoricalSourceTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repos = self.root / "repos"
        self.repo = self.repos / "sample"
        self.repo.mkdir(parents=True)
        self.dest = self.root / "sources"
        self.manifest = self.root / "manifest.json"
        self.marker = self.root / "executed"
        self.path = "pkg/tests/nested/test_sample.py"
        self.git("init", "--object-format=sha1")
        self.git("config", "user.name", "Synthetic fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.autocrlf", "false")
        self.git("config", "core.hooksPath", str(self.root / "no-hooks"))
        self.before_bytes = b"def test_sample():\r\n    assert True\r\n"
        self.after_bytes = (
            f"from pathlib import Path\nPath({str(self.marker)!r}).touch()\n"
            "def test_sample():\n    assert actual == expected\n"
        ).encode()
        before = self.revision(self.before_bytes, [2])
        after = self.revision(self.after_bytes, [])
        self.pair = {
            "repo": "example/sample", "project": "sample", "path": self.path,
            "rule": "TST001", "rationale": "Synthetic test fixture",
            "before": before, "after": after,
        }
        self.data = {
            "schema": historical.SCHEMA, "label_status": historical.LABEL_STATUS,
            "selection": "Synthetic integration test", "pairs": [self.pair],
        }

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.repo), *args], check=True, capture_output=True,
            env=sources.git_environment(), timeout=30,
        ).stdout.decode().strip()

    def revision(self, raw, lines):
        path = self.repo / self.path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        self.git("add", "--", self.path)
        self.git("commit", "-m", "Synthetic revision")
        commit = self.git("rev-parse", "HEAD")
        return {
            "commit": commit, "blob": self.git("rev-parse", f"{commit}:{self.path}"),
            "sha256": hashlib.sha256(raw).hexdigest(), "expected_lines": lines,
        }

    def materialize(self):
        self.manifest.write_text(json.dumps(self.data), encoding="utf-8")
        return sources.run(self.repos, self.dest, self.manifest)

    def test_materializes_exact_git_objects_without_checkout_or_execution(self):
        # Dirty working-tree content and unrelated content must not be copied.
        (self.repo / self.path).write_text("dirty working tree\n")
        (self.repo / "unrelated.txt").write_text("unrelated\n")
        report = self.materialize()
        self.assertEqual(report["verified_files"], 2)
        self.assertEqual(report["manifest_sha256"], hashlib.sha256(self.manifest.read_bytes()).hexdigest())
        self.assertEqual((self.dest / "sample/before" / self.path).read_bytes(), self.before_bytes)
        self.assertEqual((self.dest / "sample/after" / self.path).read_bytes(), self.after_bytes)
        self.assertEqual(len([path for path in self.dest.rglob("*") if path.is_file()]), 2)
        self.assertEqual(historical.run(self.dest, self.manifest)["exact_pairs"], 1)
        self.assertFalse(self.marker.exists())
        self.assertEqual((self.repo / self.path).read_text(), "dirty working tree\n")

    def test_wrong_blob_or_sha256_rejected_without_publishing(self):
        for field, value in (("blob", "0" * 40), ("sha256", "0" * 64)):
            with self.subTest(field=field):
                original = self.pair["after"][field]
                self.pair["after"][field] = value
                with self.assertRaises(ValueError):
                    self.materialize()
                self.assertFalse(self.dest.exists())
                self.assertEqual(list(self.root.glob(".historical-stage-*")), [])
                self.pair["after"][field] = original

    def test_first_parent_required(self):
        self.pair["before"], self.pair["after"] = self.pair["after"], self.pair["before"]
        self.pair["before"]["expected_lines"] = [2]
        self.pair["after"]["expected_lines"] = []
        with self.assertRaisesRegex(ValueError, "first parent"):
            self.materialize()
        self.assertFalse(self.dest.exists())

    def test_missing_commit_or_repository_fails_closed(self):
        original = self.pair["before"]["commit"]
        self.pair["before"]["commit"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "Local Git object unavailable"):
            self.materialize()
        self.pair["before"]["commit"] = original
        self.repo.rename(self.repos / "other")
        with self.assertRaisesRegex(ValueError, "Missing or symlinked"):
            self.materialize()
        self.assertFalse(self.dest.exists())

    def test_existing_output_never_replaced(self):
        self.dest.mkdir()
        marker = self.dest / "keep"
        marker.write_text("keep")
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.materialize()
        self.assertEqual(marker.read_text(), "keep")
        self.assertEqual(list(self.dest.iterdir()), [marker])

    def test_wrong_tree_path_rejected_even_if_blob_exists(self):
        self.pair["path"] = "tests/test_other.py"
        with self.assertRaisesRegex(ValueError, "Pinned regular file/blob"):
            self.materialize()
        self.assertFalse(self.dest.exists())

    def test_git_symlink_entry_rejected_even_with_matching_hashes(self):
        raw = b"target.py"
        target = self.repo / "link-content"
        target.write_bytes(raw)
        blob = self.git("hash-object", "-w", str(target))
        self.git("update-index", "--cacheinfo", f"120000,{blob},{self.path}")
        self.git("commit", "-m", "Synthetic symlink revision")
        self.pair["before"] = {**self.pair["after"], "expected_lines": [2]}
        self.pair["after"] = {
            "commit": self.git("rev-parse", "HEAD"), "blob": blob,
            "sha256": hashlib.sha256(raw).hexdigest(), "expected_lines": [],
        }
        with self.assertRaisesRegex(ValueError, "Pinned regular file/blob"):
            self.materialize()
        self.assertFalse(self.dest.exists())

    def test_git_replace_refs_do_not_change_selected_objects(self):
        self.git("replace", self.pair["before"]["commit"], self.pair["after"]["commit"])
        self.assertEqual(self.materialize()["verified_files"], 2)
        self.assertEqual((self.dest / "sample/before" / self.path).read_bytes(), self.before_bytes)

    def test_oversized_blob_rejected_before_publishing(self):
        with patch.object(sources, "MAX_SOURCE_BYTES", 1):
            with self.assertRaisesRegex(ValueError, "exceeds size limit"):
                self.materialize()
        self.assertFalse(self.dest.exists())

    def test_inherited_git_environment_cannot_change_object_selection(self):
        with patch.dict(os.environ, {"GIT_DIR": str(self.root / "missing"),
                                    "GIT_ALLOW_PROTOCOL": "https", "GIT_NO_REPLACE_OBJECTS": "0"}):
            env = sources.git_environment()
            self.assertNotIn("GIT_DIR", env)
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "")
            self.assertEqual(env["GIT_NO_REPLACE_OBJECTS"], "1")
            self.assertEqual(self.materialize()["verified_files"], 2)

    def test_cli_reports_success_and_rejects_existing_directory(self):
        self.manifest.write_text(json.dumps(self.data), encoding="utf-8")
        args = ["--repos", str(self.repos), "--sources", str(self.dest), "--manifest", str(self.manifest)]
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(sources.main(args), 0)
        self.assertEqual(json.loads(output.getvalue())["verified_files"], 2)
        with redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
            sources.main(args)
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(output.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
