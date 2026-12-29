"""Offline tests for the TST008 scope-boundary benchmark."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tests import benchmark_tst008_boundaries as benchmark


BOUNDARY = (
    "def test_boundary():\n"
    "    try:\n"
    "        assert value == expected\n"
    "    except Exception:\n"
    "        pass\n"
)
POSITIVE = BOUNDARY.replace("except Exception:", "except AssertionError:")


class TST008BoundaryTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.manifest_path = self.root / "manifest.json"
        project = "sample"
        path = "pkg/tests/test_boundary.py"
        # Invalid-input tests intentionally assign values of different types.
        self.case: dict[str, object] = {
            "project": project, "repo": "example/sample",
            "path": path,
            "commit": "a" * 40, "fix": "b" * 40,
            "control_lines": [4], "scope_rationale": "Synthetic broad catch control",
        }
        self.source_path = self.root / project / path
        self.source_path.parent.mkdir(parents=True)
        self.write_source(BOUNDARY)
        self.cases = [self.case]
        self.manifest: dict[str, object] = {
            "schema": benchmark.SCHEMA, "label_status": benchmark.LABEL_STATUS,
            "selection": "Synthetic regression fixtures", "cases": self.cases,
        }

    def write_source(self, content):
        raw = content.encode()
        self.source_path.write_bytes(raw)
        self.case["blob"] = hashlib.sha1(
            b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw, usedforsecurity=False,
        ).hexdigest()
        self.case["sha256"] = hashlib.sha256(raw).hexdigest()

    def run_benchmark(self):
        self.manifest_path.write_text(json.dumps(self.manifest))
        return benchmark.run(self.root, self.manifest_path)

    def test_manifest_has_three_projects_and_five_prior_reviewed_lines(self):
        cases = benchmark.validate_manifest(json.loads(benchmark.MANIFEST.read_bytes()))
        self.assertEqual(len(cases), 3)
        self.assertEqual(sum(len(case["control_lines"]) for case in cases), 5)

    def test_broad_catch_excluded_but_not_claimed_defect_free(self):
        report = self.run_benchmark()
        self.assertEqual(report["excluded_control_line_count"], 1)
        self.assertEqual(report["unexpected_control_line_count"], 0)
        self.assertEqual(report["label_status"], benchmark.LABEL_STATUS)
        self.assertIn("REL001", report["observations"][0]["other_rule_ids"])

    def test_control_hit_is_a_boundary_mismatch(self):
        # Deliberate synthetic mislabeled control: the runner must surface it.
        self.write_source(POSITIVE)
        report = self.run_benchmark()
        self.assertEqual(report["excluded_control_line_count"], 0)
        self.assertEqual(report["unexpected_control_line_count"], 1)
        self.assertEqual(report["observations"][0]["unexpected_control_lines"], [4])

    def test_unreviewed_positive_is_not_scored_as_a_control_mismatch(self):
        self.write_source(BOUNDARY + "\n" + POSITIVE.replace("test_boundary", "test_unreviewed"))
        report = self.run_benchmark()
        self.assertEqual(report["excluded_control_line_count"], 1)
        self.assertEqual(report["unexpected_control_line_count"], 0)
        self.assertEqual(report["unreviewed_tst008_line_count"], 1)
        self.assertEqual(report["observations"][0]["unreviewed_tst008_lines"], [10])

    def test_invalid_control_position_rejected_before_analysis(self):
        self.case["control_lines"] = [3]
        with patch.object(benchmark, "analyze_ast") as analyzer:
            with self.assertRaisesRegex(ValueError, "not an exception handler"):
                self.run_benchmark()
            analyzer.assert_not_called()

    def test_hash_drift_rejected(self):
        self.source_path.write_text("changed")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.run_benchmark()

    def test_invalid_case_metadata_rejected(self):
        original = deepcopy(self.case)
        for field, value in (
            ("control_lines", []), ("control_lines", [4, 4]), ("control_lines", [True]),
            ("scope_rationale", " "), ("fix", "a" * 40), ("blob", "garbage"),
            ("path", "tests/../test_escape.py"),
        ):
            with self.subTest(field=field, value=value):
                self.case[field] = value
                with patch.object(benchmark, "read_source") as reader:
                    with self.assertRaises(ValueError):
                        self.run_benchmark()
                    reader.assert_not_called()
                self.case.update(original)

    def test_duplicate_project_rejected(self):
        self.cases.append(deepcopy(self.case))
        with self.assertRaisesRegex(ValueError, "Duplicate project"):
            self.run_benchmark()

    def test_source_never_executed(self):
        marker = self.root / "executed"
        self.write_source(BOUNDARY + f"\nfrom pathlib import Path\nPath({str(marker)!r}).touch()\n")
        self.assertEqual(self.run_benchmark()["excluded_control_line_count"], 1)
        self.assertFalse(marker.exists())

    def test_cli_exit_codes(self):
        self.manifest_path.write_text(json.dumps(self.manifest))
        args = ["--sources", str(self.root), "--manifest", str(self.manifest_path)]
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(benchmark.main(args), 0)
        self.assertEqual(json.loads(output.getvalue())["control_line_count"], 1)
        self.write_source(POSITIVE)
        self.manifest_path.write_text(json.dumps(self.manifest))
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(benchmark.main(args), 1)
        self.assertEqual(json.loads(output.getvalue())["unexpected_control_line_count"], 1)
        self.case["control_lines"] = [99]
        self.manifest_path.write_text(json.dumps(self.manifest))
        with redirect_stderr(StringIO()), redirect_stdout(StringIO()) as output, self.assertRaises(SystemExit) as caught:
            benchmark.main(args)
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(output.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
