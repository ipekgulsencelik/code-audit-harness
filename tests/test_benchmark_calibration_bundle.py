"""Validate bundle orchestration without interpreting independent scores as one."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from tests import benchmark_calibration_bundle as bundle


class CalibrationBundleTests(unittest.TestCase):
    def setUp(self):
        self.real_root = Path("real-sources")
        self.historical_root = Path("historical-sources")
        self.boundary_root = Path("boundary-sources")
        self.real_report: dict[str, object] = {
            "mismatches": [], "micro": {"tp": 0, "precision": None, "recall": None},
        }
        self.historical_report: dict[str, object] = {
            "exact_pairs": 11, "pairs": 11, "uncovered_rules": ["TST008"],
        }
        self.boundary_report: dict[str, object] = {
            "unexpected_control_line_count": 0, "unreviewed_tst008_line_count": 2,
        }
        self.synthetic_report: dict[str, object] = {
            "mismatches": [], "suite": "test-intelligence", "cases": 500,
        }
        self.real_runner = self.start_patch(bundle.real, "run", self.real_report)
        self.historical_runner = self.start_patch(bundle.historical, "run", self.historical_report)
        self.boundary_runner = self.start_patch(bundle.boundary, "run", self.boundary_report)
        self.synthetic_runner = self.start_patch(bundle.synthetic, "measure", self.synthetic_report)
        self.args = [
            "--real-sources", str(self.real_root),
            "--historical-sources", str(self.historical_root),
            "--boundary-sources", str(self.boundary_root),
            "--repeats", "2",
        ]

    def start_patch(self, module, name, result):
        handle = patch.object(module, name, return_value=result)
        self.addCleanup(handle.stop)
        return handle.start()

    def run_bundle(self):
        return bundle.run(self.real_root, self.historical_root, self.boundary_root, 2)

    def test_reruns_every_current_suite_and_preserves_individual_scores(self):
        report = self.run_bundle()
        self.real_runner.assert_called_once_with(self.real_root)
        self.historical_runner.assert_called_once_with(self.historical_root)
        self.boundary_runner.assert_called_once_with(self.boundary_root)
        self.synthetic_runner.assert_called_once_with(2, "test-intelligence")
        self.assertEqual(report["reports"], {
            "real_project": self.real_report,
            "historical": self.historical_report,
            "scope_boundary": self.boundary_report,
            "synthetic": self.synthetic_report,
        })
        self.assertTrue(report["all_suites_match_expected_labels"])
        self.assertNotIn("micro", report)
        self.assertNotIn("accuracy", report)
        self.assertEqual(report["historical_uncovered_rules"], ["TST008"])
        self.assertEqual(report["unreviewed_boundary_tst008_lines"], 2)
        self.assertEqual(report["rules_sha256"], hashlib.sha256(bundle.RULES_DOC.read_bytes()).hexdigest())
        self.assertEqual(report["label_status"], "authored_or_provisional_not_independently_adjudicated")

    def test_each_suite_can_independently_disagree(self):
        for name, runner, original, changes in (
            ("real_project", self.real_runner, self.real_report, {"mismatches": [1]}),
            ("historical", self.historical_runner, self.historical_report, {"exact_pairs": 10}),
            ("scope_boundary", self.boundary_runner, self.boundary_report, {"unexpected_control_line_count": 1}),
            ("synthetic", self.synthetic_runner, self.synthetic_report, {"mismatches": [1]}),
        ):
            with self.subTest(suite=name):
                runner.return_value = {**original, **changes}
                report = self.run_bundle()
                self.assertFalse(report["all_suites_match_expected_labels"])
                self.assertEqual([key for key, match in report["agreement_by_suite"].items() if not match], [name])
                runner.return_value = original

    def test_cli_success_and_mismatch(self):
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(bundle.main(self.args), 0)
        self.assertEqual(json.loads(output.getvalue())["schema"], bundle.SCHEMA)
        self.historical_runner.return_value = {**self.historical_report, "exact_pairs": 10}
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(bundle.main(self.args), 1)
        self.assertFalse(json.loads(output.getvalue())["agreement_by_suite"]["historical"])

    def test_invalid_source_fails_closed_without_partial_report(self):
        self.boundary_runner.side_effect = ValueError("Invalid pinned source")
        with redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
            bundle.main(self.args)
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(output.getvalue(), "")
        self.synthetic_runner.assert_not_called()

    def test_repeats_validation_precedes_external_reads(self):
        with self.assertRaises(ValueError):
            bundle.run(self.real_root, self.historical_root, self.boundary_root, True)
        args = [*self.args[:-1], "0"]
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
            bundle.main(args)
        self.assertEqual(caught.exception.code, 2)
        self.real_runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
