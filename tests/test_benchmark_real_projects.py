"""Regression tests for the offline real-project calibration runner."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from typing import Any
import unittest
from unittest.mock import patch

from tests import benchmark_real_projects as benchmark


class RealProjectBenchmarkTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.manifest_path = self.root / "manifest.json"
        self.manifest: dict[str, Any] = {
            "schema": benchmark.SCHEMA,
            "label_status": benchmark.LABEL_STATUS,
            "selection": "Artificial runner unit-test fixtures, not external evidence.",
            "cases": [],
        }

    def add_case(self, name, source, expected):
        path = f"tests/test_{name}.py"
        raw = source.encode()
        file = self.root / "example" / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(raw)
        case = {
            "project": "example",
            "repo": "org/example",
            "commit": "a" * 40,
            "path": path,
            "blob": hashlib.sha1(
                b"blob " + str(len(raw)).encode() + b"\0" + raw, usedforsecurity=False,
            ).hexdigest(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "expected": expected,
            "label_rationale": "Synthetic runner fixture.",
        }
        self.manifest["cases"].append(case)
        return file

    def write_manifest(self):
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")

    def run_benchmark(self):
        self.write_manifest()
        return benchmark.run(self.root, self.manifest_path)

    def test_committed_manifest(self):
        data = json.loads(benchmark.MANIFEST.read_text(encoding="utf-8"))
        cases = benchmark.validate_manifest(data)
        self.assertEqual(len(cases), 9)
        self.assertEqual(len({case["project"] for case in cases}), 3)
        self.assertTrue(all(case["expected"] == [] for case in cases))

    def test_fixed_rule_scope_and_undefined_positive_metrics(self):
        self.add_case("clean", "def test_valid():\n    assert result() == 1\n", [])
        report = self.run_benchmark()
        self.assertEqual(report["case_count"], 1)
        self.assertEqual(report["rules"], list(benchmark.RULES))
        self.assertEqual(set(report["by_rule"]), set(benchmark.RULES))
        self.assertEqual(report["micro"]["tn"], 10)
        self.assertEqual(report["micro"]["fp"], 0)
        self.assertIsNone(report["micro"]["precision"])
        self.assertIsNone(report["micro"]["recall"])

    def test_classifies_expected_unexpected_and_missing_detections(self):
        constant = "def test_bad():\n    assert True\n"
        clean = "def test_valid():\n    assert result() == 1\n"
        self.add_case("true_positive", constant, ["TST001"])
        self.add_case("false_positive", constant, [])
        self.add_case("false_negative", clean, ["TST001"])
        result = self.run_benchmark()
        self.assertEqual(
            {key: result["micro"][key] for key in ("tp", "fp", "fn", "tn")},
            {"tp": 1, "fp": 1, "fn": 1, "tn": 27},
        )
        self.assertEqual(result["by_rule"]["TST001"]["recall"], 0.5)
        self.assertEqual(len(result["mismatches"]), 2)

    def test_nonexecuting_and_out_of_scope(self):
        marker = self.root / "executed"
        source = (
            "from pathlib import Path\n"
            f"Path({str(marker)!r}).touch()\n"
            "def test_eval():\n    assert eval(expression) == 1\n"
        )
        self.add_case("execution", source, [])
        report = self.run_benchmark()
        self.assertFalse(marker.exists())
        self.assertIn("SEC001", report["observations"][0]["out_of_scope"])
        self.assertEqual(report["mismatches"], [])

    def test_invalid_manifest_rejected_before_scan(self):
        self.add_case("clean", "def test_valid():\n    assert result() == 1\n", [])
        original = deepcopy(self.manifest)
        for key, value in (
            ("path", "../../test_escape.py"), ("project", ".."),
            ("repo", "org/another"), ("commit", "main"),
            ("sha256", "invalid"), ("expected", ["TST011"]),
            ("expected", ["TST001", "TST001"]), ("label_rationale", ""),
        ):
            with self.subTest(key=key, value=value):
                self.manifest = deepcopy(original)
                self.manifest["cases"][0][key] = value
                with patch.object(benchmark, "scan_case") as scan:
                    with self.assertRaises(ValueError):
                        self.run_benchmark()
                    scan.assert_not_called()

    def test_duplicate_and_conflicting_project_revision_rejected(self):
        self.add_case("clean", "def test_valid():\n    assert result() == 1\n", [])
        original = deepcopy(self.manifest["cases"][0])
        self.manifest["cases"].append(deepcopy(original))
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.run_benchmark()
        self.manifest["cases"][1]["path"] = "tests/test_another.py"
        self.manifest["cases"][1]["commit"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            self.run_benchmark()

    def test_missing_and_changed_bytes_rejected(self):
        file = self.add_case("clean", "def test_valid():\n    assert result() == 1\n", [])
        file.write_text("changed", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.run_benchmark()
        file.unlink()
        with self.assertRaisesRegex(ValueError, "Missing"):
            self.run_benchmark()

    def test_incorrect_blob_rejected(self):
        self.add_case("clean", "def test_valid():\n    assert result() == 1\n", [])
        self.manifest["cases"][0]["blob"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "Git blob mismatch"):
            self.run_benchmark()

    def test_symlink_rejected_even_when_bytes_match(self):
        file = self.add_case("clean", "def test_valid():\n    assert result() == 1\n", [])
        target = self.root / "outside.py"
        file.rename(target)
        try:
            file.symlink_to(target)
        except OSError:
            self.skipTest("Symlinks unavailable")
        with self.assertRaisesRegex(ValueError, "symlinked"):
            self.run_benchmark()

    def test_over_limit_source_rejected(self):
        self.add_case("huge", "#" * (benchmark.MAX_SOURCE_BYTES + 1), [])
        with self.assertRaisesRegex(ValueError, "exceeds limit"):
            self.run_benchmark()

    def test_unparseable_source_never_counted_as_clean(self):
        self.add_case("broken", "def test_broken(:\n", [])
        with self.assertRaisesRegex(ValueError, "Unparseable"):
            self.run_benchmark()

    def test_cli_exit_codes_and_no_partial_report(self):
        self.add_case("bad", "def test_bad():\n    assert True\n", [])
        self.write_manifest()
        command = [
            sys.executable, str(Path(benchmark.__file__)), "--sources", str(self.root),
            "--manifest", str(self.manifest_path),
        ]
        mismatch = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(mismatch.returncode, 1, mismatch.stderr)
        self.assertEqual(json.loads(mismatch.stdout)["micro"]["fp"], 1)
        self.manifest["cases"][0]["expected"] = ["TST001"]
        self.write_manifest()
        success = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(success.returncode, 0, success.stderr)
        self.manifest["cases"][0]["sha256"] = "b" * 64
        self.write_manifest()
        invalid = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(invalid.returncode, 2)
        self.assertEqual(invalid.stdout, "")


if __name__ == "__main__":
    unittest.main()
