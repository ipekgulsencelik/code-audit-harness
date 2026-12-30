"""Regression checks for labeled outcomes, measurement and baseline handling."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from typing import TYPE_CHECKING

if TYPE_CHECKING or __package__:
    from . import benchmark_evaluation as bench
else:
    import benchmark_evaluation as bench


class EvaluationTest(unittest.TestCase):
    current: dict

    @classmethod
    def setUpClass(cls):
        cls.current = bench.measure(1)

    def test_corpus_labels(self):
        self.assertEqual(self.current["mismatches"], [])
        self.assertEqual(len(self.current["by_rule"]), 19)
        self.assertEqual(self.current["cases"], 70)
        self.assertEqual(self.current["micro"]["tp"], 36)
        self.assertEqual(self.current["micro"]["tn"], 1294)
        self.assertGreater(self.current["peak_python_bytes"], 0)
        self.assertGreater(self.current["median_ms"], 0)

    def test_rates_from_counts(self):
        result = bench.metrics({0, 1, 2}, {1, 2, 3}, 7)
        self.assertEqual(result["f1"], 2 / 3)
        self.assertEqual(result["false_negative_rate"], 1 / 3)
        self.assertEqual(result["false_positive_rate"], 1 / 4)
        self.assertEqual(bench.metrics({0}, set(), 1)["f1"], 0)
        empty = bench.metrics(set(), set(), 1)
        self.assertIsNone(empty["f1"])
        self.assertIsNone(empty["false_negative_rate"])

    def test_wrong_rule_and_new_rule(self):
        rows = [["REL002"], ["EXTRA"]] + bench.EXPECTED[2:]
        result = bench.evaluate(rows)
        self.assertEqual(result["micro"]["fn"], 1)
        self.assertEqual(result["micro"]["fp"], 2)
        self.assertEqual(result["by_rule"]["EXTRA"]["fp"], 1)
        self.assertEqual([row["case"] for row in result["mismatches"]], [1, 2])

    def test_invalid_prediction_rows(self):
        for row in (["B", "A"], ["A", "A"], [""], [1], ("A",)):
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "sorted unique"):
                bench.evaluate([row], bench.CASES[:1])

    def test_measurements_checked_only_for_matching_environments(self):
        for value in (True, float("inf"), None):
            before = dict(self.current, median_ms=value)
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "baseline measurement"):
                bench.compare(self.current, before)
            before["machine"] = "different"
            self.assertIsNone(bench.compare(self.current, before)["performance"])

    def test_comparison_recomputes_metrics(self):
        before = dict(self.current, predictions=[[]] + bench.EXPECTED[1:], micro={})
        delta = bench.compare(self.current, before)
        self.assertEqual(delta["changed_cases"], [1])
        self.assertEqual(delta["micro"]["fn"], -1)
        self.assertEqual(delta["micro"]["tp"], 1)
        self.assertEqual(delta["performance"]["median_ms"], 0)

    def test_skip_performance_on_environment_change(self):
        for key in ("python", "platform", "machine", "repeats"):
            before = {**self.current, key: "different"}
            self.assertIsNone(bench.compare(self.current, before)["performance"])

    def test_incompatible_reports(self):
        edit: dict
        for edit in ({"corpus_sha256": "other"}, {"schema": "other"}, {"predictions": []},
                     {"predictions": [["X", "X"]] + bench.EXPECTED[1:]},
                     {"predictions": [["EXTRA"]] + bench.EXPECTED[1:]},
                     {"median_ms": float("nan")}, {"peak_python_bytes": -1}):
            with self.assertRaises(ValueError):
                bench.compare(self.current, {**self.current, **edit})

    def test_unstable_passes_and_tracer_cleanup(self):
        rows: tuple[list, ...]
        for rows in ((bench.EXPECTED, []), (bench.EXPECTED, bench.EXPECTED, [])):
            with patch.object(bench, "scan", side_effect=rows), self.assertRaises(ValueError):
                bench.measure(1)
            self.assertFalse(bench.tracemalloc.is_tracing())

    def test_cli_round_trip(self):
        with TemporaryDirectory() as tmp, patch.object(bench, "measure", return_value=dict(self.current)):
            path = Path(tmp) / "baseline.json"
            path.write_text(json.dumps(self.current), encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(bench.main(["--baseline", str(path)]), 0)
            self.assertEqual(json.loads(output.getvalue())["delta"]["changed_cases"], [])
            path.write_text("{}", encoding="utf-8")
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                bench.main(["--baseline", str(path)])
            self.assertEqual(error.exception.code, 2)

    def test_mismatch_exit(self):
        with patch.object(bench, "measure", return_value={"mismatches": [1]}), redirect_stdout(StringIO()):
            self.assertEqual(bench.main([]), 1)

    def test_repeat_bounds(self):
        for value in (0, 101, True):
            with self.assertRaises(ValueError):
                bench.measure(value)


class ExtendedEvaluationTest(unittest.TestCase):
    def test_distinct_paired_modules(self):
        import ast
        self.assertEqual(len(bench.FULL), 500)
        modules = {ast.dump(ast.parse(source)) for _, source, _ in bench.EXTENDED}
        self.assertEqual(len(modules), 430)
        self.assertEqual(len({path for path, _, _ in bench.EXTENDED}), 215)
        for positive, control in zip(bench.EXTENDED[::2], bench.EXTENDED[1::2]):
            self.assertEqual(positive[0], control[0])
            self.assertEqual(len(positive[2]), 2)
            self.assertFalse(control[2])

    def test_every_edit_has_ten_distinct_partners(self):
        partners: dict[str, set[str]] = {}
        for path, _, _ in bench.EXTENDED[::2]:
            a, b = Path(path).stem.split("_")
            self.assertNotEqual(a, b)
            partners.setdefault(a, set()).add(b)
            partners.setdefault(b, set()).add(a)
        self.assertEqual(len(partners), 43)
        self.assertEqual({len(values) for values in partners.values()}, {10})

    def test_control_false_alarm_breaks_one_pair(self):
        rows = [sorted(labels) for _, _, labels in bench.FULL]
        self.assertEqual(bench.breakdown(rows)["exact_pairs"], 215)
        rows[len(bench.CASES) + 1] = ["REL002"]
        report = bench.breakdown(rows)
        self.assertEqual(report["core"]["fp"], 0)
        self.assertEqual(report["extension"]["fp"], 1)
        self.assertEqual(report["exact_pairs"], 214)

    def test_full_suite_has_no_remaining_loop_misses(self):
        rows = bench.scan(bench.FULL)
        self.assertEqual(bench.evaluate(rows, bench.FULL)["mismatches"], [])
        self.assertEqual(bench.breakdown(rows)["exact_pairs"], 215)

    def test_full_cli_and_baseline_compatibility(self):
        expected = [sorted(labels) for _, _, labels in bench.FULL]
        expected[len(bench.CASES)] = []
        with patch.object(bench, "scan", return_value=expected), redirect_stdout(StringIO()) as output:
            self.assertEqual(bench.main(["--suite", "full", "--repeats", "1"]), 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["cases"], 500)
        self.assertEqual(report["mismatches"][0]["path"], bench.EXTENDED[0][0])
        self.assertEqual(bench.compare(report, report)["changed_cases"], [])
        with self.assertRaises(ValueError):
            bench.compare(report, {"schema": report["schema"], "corpus_sha256": "core"})


class TestIntelligenceEvaluationTest(unittest.TestCase):
    current: dict

    @classmethod
    def setUpClass(cls):
        import warnings

        # The deliberately malformed tuple-assert fixture emits a compiler
        # warning; keep the test log focused without changing the scanner.
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="assertion is always true, perhaps remove parentheses",
                                    category=SyntaxWarning)
            cls.current = bench.measure(1, "test-intelligence")

    def test_frozen_corpus_and_complete_metrics(self):
        result = self.current
        self.assertEqual(result["suite"], "test-intelligence")
        self.assertEqual(result["cases"], 500)
        self.assertEqual(result["corpus_sha256"],
                         "5965d180d7e71176548ddefd72b3510a89024e4bfcd0092e152e58cbed02262d")
        self.assertEqual(result["mismatches"], [])
        self.assertEqual((result["micro"]["tp"], result["micro"]["tn"],
                          result["micro"]["fp"], result["micro"]["fn"]), (450, 4550, 0, 0))
        self.assertEqual(result["micro"]["precision"], 1.0)
        self.assertEqual(result["micro"]["recall"], 1.0)
        self.assertEqual(result["micro"]["f1"], 1.0)
        self.assertEqual(set(result["by_rule"]), {f"TST{n:03}" for n in range(1, 11)})
        for rule, metrics in result["by_rule"].items():
            with self.subTest(rule=rule):
                self.assertEqual((metrics["tp"], metrics["tn"], metrics["fp"], metrics["fn"]),
                                 (45, 455, 0, 0))
        self.assertEqual(result["breakdown"]["exact_pairs"], 50)
        self.assertEqual(result["breakdown"]["exact_mixed_groups"], 100)
        self.assertEqual(result["breakdown"]["single"]["tp"], 50)
        self.assertEqual(result["breakdown"]["mixed"]["tp"], 400)

    def test_fixture_balance_and_distinct_trees(self):
        import ast
        from collections import Counter

        single = bench.TEST_INTELLIGENCE_SINGLE
        mixed = bench.TEST_INTELLIGENCE_MIXED
        self.assertEqual(len(single), 100)
        self.assertEqual(len(mixed), 400)
        self.assertEqual(len({path for path, _, _ in single}), 50)
        self.assertEqual(len({path for path, _, _ in mixed}), 100)
        self.assertEqual(Counter(rule for _, _, labels in single for rule in labels),
                         {f"TST{n:03}": 5 for n in range(1, 11)})
        modules = {ast.dump(ast.parse(source)) for _, source, _ in bench.TEST_INTELLIGENCE}
        self.assertEqual(len(modules), 500)
        for positive, control in zip(single[::2], single[1::2]):
            self.assertEqual(positive[0], control[0])
            self.assertEqual(len(positive[2]), 1)
            self.assertFalse(control[2])

    def test_all_mixed_groups_cover_both_independent_edits(self):
        mixed = bench.TEST_INTELLIGENCE_MIXED
        for i in range(0, len(mixed), 4):
            both, left, right, clean = mixed[i:i + 4]
            self.assertEqual(len({row[0] for row in (both, left, right, clean)}), 1)
            self.assertEqual(len(both[2]), 2)
            self.assertEqual(len(left[2]), 1)
            self.assertEqual(len(right[2]), 1)
            self.assertEqual(left[2] | right[2], both[2])
            self.assertFalse(left[2] & right[2])
            self.assertFalse(clean[2])

    def test_design_disabled_preserves_default_gate(self):
        import warnings

        strategies = bench.default_strategies(False)
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="assertion is always true, perhaps remove parentheses",
                                    category=SyntaxWarning)
            for path, source, _ in bench.TEST_INTELLIGENCE:
                self.assertEqual(bench.analyze_ast(source, path, strategies), [], path)

    def test_miss_wrong_rule_and_unexpected_non_test_rule(self):
        rows = [sorted(labels) for _, _, labels in bench.TEST_INTELLIGENCE]
        rows[0] = ["TST010"]  # one missed TST001 and one wrong TST010
        rows[100] = rows[100][:1]  # one missing rule in the first mixed group
        rows[103] = ["REL002"]  # one unrelated false alarm in its clean case
        result = bench.evaluate(rows, bench.TEST_INTELLIGENCE)
        self.assertEqual((result["micro"]["fp"], result["micro"]["fn"]), (2, 2))
        self.assertEqual(result["by_rule"]["REL002"]["fp"], 1)
        breakdown = bench.intelligence_breakdown(rows)
        self.assertEqual(breakdown["exact_pairs"], 49)
        self.assertEqual(breakdown["exact_mixed_groups"], 99)
        with patch.object(bench, "scan", return_value=rows), redirect_stdout(StringIO()) as output:
            self.assertEqual(bench.main(["--suite", "test-intelligence", "--repeats", "1"]), 1)
        report = json.loads(output.getvalue())
        self.assertEqual([item["case"] for item in report["mismatches"]], [1, 101, 104])
        self.assertEqual(report["mismatches"][0]["path"], bench.TEST_INTELLIGENCE[0][0])

    def test_baseline_comparison_and_suite_isolation(self):
        self.assertEqual(bench.compare(self.current, self.current)["changed_cases"], [])
        self.assertEqual(len(bench.corpus("core")), 70)
        self.assertEqual(len(bench.corpus("full")), 500)
        baseline = dict(self.current, corpus_sha256="different-corpus")
        with self.assertRaises(ValueError):
            bench.compare(self.current, baseline)
        with patch.object(bench, "measure", return_value=self.current), redirect_stdout(StringIO()) as output:
            self.assertEqual(bench.main(["--suite", "test-intelligence", "--repeats", "1"]), 0)
        self.assertEqual(json.loads(output.getvalue())["suite"], "test-intelligence")
