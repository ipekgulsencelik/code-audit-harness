"""Regression warnings must distinguish lost detections from plan changes."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts.mutation_regression import NAMES, compare, main, snapshot


def sample(lost: int = 0) -> dict:
    return {"schema_version": 2, "target": "example", "input_sha256": {"example": "a" * 64},
            "error": 0, "score": 0.5, "total": 2, "killed": 1, "survived": 1,
            "mutations": [{"line": i + 1, "byte_column": 3, "family": "comparison",
                           "before": "<", "after": "<=",
                           "outcome": "survived" if i == lost else "killed"} for i in range(2)]}


class RegressionTest(unittest.TestCase):
    def setUp(self):
        base = snapshot(sample())
        assert base is not None
        self.base = base

    def test_same_score_can_hide_a_regression(self):
        row = compare(self.base, snapshot(sample(1)))
        self.assertEqual(row["status"], "regression")
        self.assertEqual(row["new_survivors"], [1])

    def test_stable_and_improved(self):
        self.assertEqual(compare(self.base, self.base)["status"], "stable")
        self.assertEqual(compare(self.base, dict(self.base, survivors=[]))["status"], "improved")

    def test_changed_source_and_operators_are_not_equivalent(self):
        report = sample(1)
        report["input_sha256"]["example"] = "b" * 64
        self.assertEqual(compare(self.base, snapshot(report))["status"], "plan changed")
        report = sample(1)
        report["mutations"][0]["after"] = ">"
        changed = snapshot(report)
        assert changed is not None
        row = compare(self.base, dict(changed, survivors=[0, 1]))
        self.assertEqual(row["status"], "plan changed, lower rate")
        self.assertIsNone(row["new_survivors"])

    def test_invalid_or_incomplete(self):
        with self.assertRaises(ValueError):
            snapshot(dict(sample(), killed=2))
        with self.assertRaises(ValueError):
            compare(dict(self.base, survivors=[2]), None)
        self.assertEqual(compare(self.base, snapshot({"score": None}))["status"], "incomplete")

    def test_annotations_and_no_automatic_baseline_update(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()), redirect_stderr(StringIO()) as log:
            root = Path(tmp)
            baseline = root / "baseline.json"
            original = json.dumps({"version": 1, "profiles": dict.fromkeys(NAMES, self.base)})
            baseline.write_text(original)
            for name in NAMES:
                (root / f"{name}.json").write_text(json.dumps(sample(1)))
            self.assertEqual(main(root, baseline), 0)
            self.assertIn("::warning title=New survivor::budget line 2", log.getvalue())
            self.assertTrue((root / "candidate.json").exists())
            self.assertEqual(baseline.read_text(), original)

    def test_duplicate_sites_rejected_even_with_different_outcomes(self):
        report = sample()
        report["mutations"][1]["line"] = report["mutations"][0]["line"]
        with self.assertRaisesRegex(ValueError, "Invalid mutation plan"):
            snapshot(report)

    def test_invalid_reference_rejected_before_incomplete_result(self):
        for indices in ([False], [-1], [0, 0]):
            with self.subTest(indices=indices):
                with self.assertRaisesRegex(ValueError, "Invalid reference profile"):
                    compare(dict(self.base, survivors=indices), None)

    def test_equal_rates_across_different_totals_do_not_signal_a_drop(self):
        current = dict(self.base, plan="b" * 64, total=4, survivors=[0, 1])
        row = compare(self.base, current)
        self.assertEqual(row["status"], "plan changed")
        self.assertIsNone(row["new_survivors"])

    def test_new_survivor_takes_priority_over_higher_score(self):
        baseline = dict(self.base, total=3, survivors=[0, 1])
        row = compare(baseline, dict(baseline, survivors=[2]))
        self.assertEqual(row["status"], "regression")
        self.assertEqual(row["new_survivors"], [2])
