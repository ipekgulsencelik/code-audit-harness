"""Offline regression tests for historical before/after line evaluation."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
import unittest
from unittest.mock import patch

from tests import benchmark_historical_fixes as benchmark


class HistoricalFixBenchmarkTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.manifest_path = self.root / "manifest.json"
        self.pair: dict[str, Any] = {
            "project": "example",
            "repo": "org/example",
            "path": "tests/nested/test_example.py",
            "rule": "TST001",
            "rationale": "Synthetic runner regression fixture.",
            "before": self.revision("before", "def test_bad():\n    assert True\n", [2]),
            "after": self.revision("after", "def test_bad():\n    assert value == 1\n", []),
        }
        self.manifest: dict[str, Any] = {
            "schema": benchmark.SCHEMA,
            "label_status": benchmark.LABEL_STATUS,
            "selection": "Synthetic runner fixture, not external evidence.",
            "pairs": [self.pair],
        }

    def revision(self, phase, source, lines):
        raw = source.encode()
        path = self.root / "example" / phase / "tests/nested/test_example.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return {
            "commit": ("a" if phase == "before" else "b") * 40,
            "blob": hashlib.sha1(
                b"blob " + str(len(raw)).encode() + b"\0" + raw, usedforsecurity=False,
            ).hexdigest(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "expected_lines": lines,
        }

    def run_benchmark(self):
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        return benchmark.run(self.root, self.manifest_path)

    def test_committed_manifest(self):
        data = json.loads(benchmark.MANIFEST.read_text(encoding="utf-8"))
        pairs = benchmark.validate_manifest(data)
        self.assertEqual(len(pairs), 11)
        self.assertEqual(sum(len(p["before"]["expected_lines"]) for p in pairs), 17)
        self.assertEqual({p["rule"] for p in pairs}, {"TST001", "TST002", "TST003", "TST004", "TST005", "TST006", "TST007", "TST009", "TST010"})

    def test_exact_before_after(self):
        result = self.run_benchmark()
        self.assertEqual(result["exact_pairs"], 1)
        self.assertEqual(result["matched_lines"], 1)
        self.assertEqual(result["missed_lines"], 0)
        self.assertEqual(result["unexpected_lines"], 0)

    def test_self_comparison_before_after(self):
        self.pair["rule"] = "TST005"
        self.pair["before"] = self.revision(
            "before", "def test_bad():\n    assert value == value\n", [2],
        )
        self.pair["after"] = self.revision(
            "after", "def test_bad():\n    assert value == expected\n", [],
        )
        result = self.run_benchmark()
        self.assertEqual(result["exact_pairs"], 1)
        self.assertEqual(result["matched_lines"], 1)
        self.assertEqual(result["observations"][0]["before"]["actual_lines"], [2])
        self.assertEqual(result["observations"][0]["after"]["actual_lines"], [])

    def test_conditional_only_assertion_before_after(self):
        self.pair["rule"] = "TST006"
        self.pair["before"] = self.revision(
            "before", "def test_bad():\n    item = load()\n    if item:\n        assert item.value == expected\n", [3],
        )
        self.pair["after"] = self.revision(
            "after", "def test_bad():\n    item = load()\n    assert item is not None\n    assert item.value == expected\n", [],
        )
        result = self.run_benchmark()
        self.assertEqual(result["exact_pairs"], 1)
        self.assertEqual(result["matched_lines"], 1)
        self.assertEqual(result["observations"][0]["before"]["actual_lines"], [3])
        self.assertEqual(result["observations"][0]["after"]["actual_lines"], [])

    def test_silent_early_return_before_after(self):
        self.pair["rule"] = "TST007"
        self.pair["before"] = self.revision(
            "before", "def test_bad():\n    if config.disabled:\n        return\n    actual = load()\n    assert actual == expected\n", [2],
        )
        self.pair["after"] = self.revision(
            "after", "def test_bad():\n    if config.disabled:\n        pytest.skip('unsupported')\n    actual = load()\n    assert actual == expected\n", [],
        )
        result = self.run_benchmark()
        self.assertEqual(result["exact_pairs"], 1)
        self.assertEqual(result["matched_lines"], 1)
        self.assertEqual(result["observations"][0]["before"]["actual_lines"], [2])
        self.assertEqual(result["observations"][0]["after"]["actual_lines"], [])

    def test_missing_exception_before_after(self):
        self.pair["rule"] = "TST004"
        self.pair["before"] = self.revision(
            "before",
            "def test_bad():\n    try:\n        parse(value)\n    except ValueError as exc:\n        assert str(exc) == expected\n",
            [2],
        )
        self.pair["after"] = self.revision(
            "after",
            "def test_bad():\n    with pytest.raises(ValueError) as captured:\n        parse(value)\n    assert str(captured.value) == expected\n",
            [],
        )
        result = self.run_benchmark()
        self.assertEqual(result["exact_pairs"], 1)
        self.assertEqual(result["matched_lines"], 1)
        self.assertEqual(result["observations"][0]["before"]["actual_lines"], [2])
        self.assertEqual(result["observations"][0]["after"]["actual_lines"], [])

    def test_nested_tests_directory_and_placeholder_before_after(self):
        self.pair["rule"] = "TST002"
        self.pair["before"] = self.revision(
            "before", "async def test_bad():\n    pass\n", [1],
        )
        self.pair["after"] = self.revision(
            "after", "async def test_bad():\n    assert value == expected\n", [],
        )
        old_path = self.pair["path"]
        new_path = "src/backend/tests/nested/test_example.py"
        for phase in ("before", "after"):
            directory = self.root / "example" / phase
            target = directory / new_path
            target.parent.mkdir(parents=True)
            (directory / old_path).rename(target)
        self.pair["path"] = new_path
        result = self.run_benchmark()
        self.assertEqual(result["exact_pairs"], 1)
        self.assertEqual(result["matched_lines"], 1)

    def test_suffix_test_filename_supported(self):
        old_path = self.pair["path"]
        new_path = "tests/nested/example_test.py"
        for phase in ("before", "after"):
            directory = self.root / "example" / phase
            (directory / old_path).rename(directory / new_path)
        self.pair["path"] = new_path
        result = self.run_benchmark()
        self.assertEqual(result["exact_pairs"], 1)
        self.assertEqual(result["matched_lines"], 1)

    def test_coverage_does_not_treat_unobserved_rules_as_passing(self):
        result = self.run_benchmark()
        self.assertEqual(set(result["by_rule"]), {"TST001"})
        self.assertEqual(result["by_rule"]["TST001"]["exact_pairs"], 1)
        self.assertEqual(result["by_rule"]["TST001"]["matched_lines"], 1)
        self.assertEqual(len(result["uncovered_rules"]), 9)
        self.assertIn("TST009", result["uncovered_rules"])

    def test_per_rule_aggregation_separates_exact_pairs_and_misses(self):
        result = self.run_benchmark()
        first = result["observations"][0]
        second = deepcopy(first)
        second["rule"] = "TST010"
        second["exact"] = False
        second["before"]["matched_lines"] = []
        second["before"]["missed_lines"] = [2]
        second["before"]["actual_lines"] = []
        summary = benchmark.by_rule_summary([first, second])
        self.assertEqual(summary["by_rule"]["TST001"]["matched_lines"], 1)
        self.assertEqual(summary["by_rule"]["TST001"]["exact_pairs"], 1)
        self.assertEqual(summary["by_rule"]["TST010"]["missed_lines"], 1)
        self.assertEqual(summary["by_rule"]["TST010"]["exact_pairs"], 0)
        self.assertEqual(len(summary["uncovered_rules"]), 8)

    def test_miss_and_unexpected_line_are_separate(self):
        self.pair["before"]["expected_lines"] = [1]
        self.pair["after"] = self.revision("after", "def test_bad():\n    assert True\n\n", [])
        result = self.run_benchmark()
        self.assertEqual(result["exact_pairs"], 0)
        self.assertEqual(result["matched_lines"], 0)
        self.assertEqual(result["missed_lines"], 1)
        self.assertEqual(result["unexpected_lines"], 2)

    def test_source_never_executed_and_other_rules_not_scored(self):
        marker = self.root / "executed"
        source = (
            "from pathlib import Path\n"
            f"Path({str(marker)!r}).touch()\n"
            "def test_bad():\n    assert eval(expression) == 1\n"
        )
        self.pair["after"] = self.revision("after", source, [])
        result = self.run_benchmark()
        self.assertFalse(marker.exists())
        self.assertEqual(result["exact_pairs"], 1)
        self.assertIn("SEC001", result["observations"][0]["after"]["out_of_scope_rules"])

    def test_invalid_pair_rejected_before_reading(self):
        original = deepcopy(self.pair)
        for key, value in (
            ("path", "tests/../../test_escape.py"),
            ("path", "tests/nested/../example_test.py"),
            ("path", "/tests/example_test.py"),
            ("path", "tests/nested/example.py"),
            ("path", "src/example_test.py"),
            ("path", "../src/tests/test_example.py"),
            ("path", "src/../tests/test_example.py"),
            ("path", "src//tests/test_example.py"),
            ("path", "src/not_tests/test_example.py"),
            ("path", "tests\\nested\\example_test.py"),
            ("project", ".."),
            ("repo", "org/another"), ("rule", "TST999"), ("rationale", ""),
        ):
            with self.subTest(key=key, value=value):
                self.pair[key] = value
                with patch.object(benchmark, "get_source") as reader:
                    with self.assertRaises(ValueError):
                        self.run_benchmark()
                    reader.assert_not_called()
                self.pair[key] = original[key]

    def test_invalid_and_duplicate_line_labels(self):
        for lines in ([], [0], [True], [2, 2], [2, 1]):
            with self.subTest(lines=lines):
                self.pair["before"]["expected_lines"] = lines
                with self.assertRaises(ValueError):
                    self.run_benchmark()
        self.pair["before"]["expected_lines"] = [3]
        with self.assertRaisesRegex(ValueError, "outside pinned source"):
            self.run_benchmark()

    def test_duplicate_project_and_identical_revision_rejected(self):
        self.manifest["pairs"].append(deepcopy(self.pair))
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.run_benchmark()
        self.manifest["pairs"].pop()
        self.pair["after"]["commit"] = self.pair["before"]["commit"]
        with self.assertRaisesRegex(ValueError, "must differ"):
            self.run_benchmark()

    def test_tampered_blob_or_unparseable_source_not_scored(self):
        self.pair["before"]["sha256"] = "c" * 64
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.run_benchmark()
        self.pair["before"] = self.revision("before", "def test_broken(:\n", [1])
        with self.assertRaisesRegex(ValueError, "Unparseable"):
            self.run_benchmark()

    def test_project_symlink_rejected(self):
        project = self.root / "example"
        target = self.root / "target"
        project.rename(target)
        try:
            project.symlink_to(target, target_is_directory=True)
        except OSError:
            self.skipTest("Symlinks unavailable")
        with self.assertRaisesRegex(ValueError, "Symlinked project"):
            self.run_benchmark()


if __name__ == "__main__":
    unittest.main()
