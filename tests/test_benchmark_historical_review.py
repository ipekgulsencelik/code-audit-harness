"""Offline tests for independent review forms and agreement semantics."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tests import benchmark_historical_fixes as historical
from tests import benchmark_historical_review as review


class HistoricalReviewTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.manifest = self.root / "manifest.json"
        self.review_path = self.root / "review.json"
        self.path = "tests/test_example.py"
        pair = {
            "project": "example", "repo": "org/example", "path": self.path,
            "rule": "TST001", "rationale": "Private provisional rationale",
            "before": self.revision("before", "def test_bad():\n    assert True\n", [2]),
            "after": self.revision("after", "def test_bad():\n    assert actual == expected\n", []),
        }
        self.manifest.write_text(json.dumps({
            "schema": historical.SCHEMA, "label_status": historical.LABEL_STATUS,
            "selection": "Synthetic test fixture only", "pairs": [pair],
        }), encoding="utf-8")
        self.form, self.index = review.prepare(self.root, self.manifest)
        self.submission = deepcopy(self.form)
        self.submission["reviewer_id"] = "synthetic-test-reviewer"
        self.submission["attests_independent"] = True
        for row, lines in zip(self.submission["revisions"], ([2], []), strict=True):
            row["lines"] = lines
            row["rationale"] = "Synthetic label for runner regression"

    def revision(self, phase, source, lines):
        raw = source.encode()
        path = self.root / "example" / phase / self.path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return {
            "commit": ("a" if phase == "before" else "b") * 40,
            "blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw,
                                 usedforsecurity=False).hexdigest(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "expected_lines": lines,
        }

    def compare(self):
        return review.compare(self.root, self.submission, self.manifest)

    def test_form_does_not_expose_provisional_labels_or_predictions(self):
        with patch.object(historical, "analyze_ast", side_effect=AssertionError("analysis forbidden")):
            form, _ = review.prepare(self.root, self.manifest)
        self.assertEqual(form, self.form)
        self.assertEqual(len(form["revisions"]), 2)
        self.assertFalse(form["attests_independent"])
        for row in form["revisions"]:
            self.assertEqual(row.keys(), {
                "repo", "path", "rule", "commit", "blob", "sha256", "line_count",
                "lines", "rationale",
            })
            self.assertIsNone(row["lines"])
            self.assertEqual(row["rationale"], "")
        self.assertNotIn("Private provisional rationale", json.dumps(form))

    def test_revision_sort_ignores_phase_order(self):
        data = json.loads(self.manifest.read_text())
        pair = data["pairs"][0]
        pair["before"]["commit"], pair["after"]["commit"] = (
            pair["after"]["commit"], pair["before"]["commit"],
        )
        self.manifest.write_text(json.dumps(data))
        form, _ = review.prepare(self.root, self.manifest)
        self.assertEqual(form["revisions"][0]["commit"], "a" * 40)
        self.assertEqual(form["revisions"][0]["sha256"], pair["after"]["sha256"])

    def test_agreement_is_not_a_human_verification_claim(self):
        with patch.object(historical, "analyze_ast", side_effect=AssertionError("analysis forbidden")):
            report = self.compare()
        self.assertEqual(report["agreed_revisions"], 2)
        self.assertEqual(report["disagreed_revisions"], 0)
        self.assertEqual(report["undecidable_revisions"], 0)
        self.assertEqual(report["independence"], "self_attested_not_verified")
        self.assertEqual(report["label_status"], historical.LABEL_STATUS)

    def test_disagreement_allows_empty_before_and_positive_after(self):
        self.submission["revisions"][0]["lines"] = []
        self.submission["revisions"][1]["lines"] = [1]
        report = self.compare()
        self.assertEqual(report["disagreed_revisions"], 2)
        self.assertEqual(report["observations"][0]["provisional_only_lines"], [2])
        self.assertEqual(report["observations"][1]["reviewer_only_lines"], [1])

    def test_undecidable_not_counted_as_agreement_or_disagreement(self):
        self.submission["revisions"][0]["lines"] = None
        report = self.compare()
        self.assertEqual(report["undecidable_revisions"], 1)
        self.assertEqual(report["agreed_revisions"], 1)
        self.assertEqual(report["disagreed_revisions"], 0)
        self.assertIsNone(report["observations"][0]["reviewer_only_lines"])

    def test_missing_attestation_or_reviewer_rejected(self):
        for field, value in (("reviewer_id", " "), ("attests_independent", 1)):
            with self.subTest(field=field):
                original = self.submission[field]
                self.submission[field] = value
                with self.assertRaises(ValueError):
                    self.compare()
                self.submission[field] = original

    def test_incomplete_review_rejected(self):
        self.submission["revisions"][0]["rationale"] = ""
        with self.assertRaises(ValueError):
            self.compare()
        self.submission["revisions"].pop(0)
        with self.assertRaises(ValueError):
            self.compare()

    def test_stale_metadata_rejected(self):
        for field in ("manifest_sha256", "rules_sha256"):
            with self.subTest(field=field):
                original = self.submission[field]
                self.submission[field] = "0" * 64
                with self.assertRaises(ValueError):
                    self.compare()
                self.submission[field] = original

    def test_duplicate_or_modified_revision_rejected(self):
        original = deepcopy(self.submission)
        self.submission["revisions"][1] = deepcopy(self.submission["revisions"][0])
        with self.assertRaises(ValueError):
            self.compare()
        self.submission = original
        self.submission["revisions"][0]["line_count"] = 2.0
        with self.assertRaises(ValueError):
            self.compare()

    def test_invalid_review_labels_rejected(self):
        for lines in ([True], [3], [0], [2, 2], [2, 1], "2"):
            with self.subTest(lines=lines):
                self.submission["revisions"][0]["lines"] = lines
                with self.assertRaises(ValueError):
                    self.compare()

    def test_source_drift_rejected(self):
        path = self.root / "example" / "before" / self.path
        path.write_text("def test_changed():\n    pass\n")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.compare()

    def test_duplicate_json_fields_rejected(self):
        self.review_path.write_text('{"schema":"a","schema":"b"}')
        with self.assertRaisesRegex(ValueError, "Duplicate review field"):
            review.read_submission(self.review_path)

    def test_cli_exit_codes_and_no_manifest_write(self):
        original = self.manifest.read_bytes()
        args = ["--sources", str(self.root), "--manifest", str(self.manifest)]
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(review.main(args), 0)
        self.assertEqual(json.loads(output.getvalue()), self.form)
        args.extend(["--review", str(self.review_path)])
        self.review_path.write_text(json.dumps(self.submission))
        with redirect_stdout(StringIO()):
            self.assertEqual(review.main(args), 0)
        self.submission["revisions"][0]["lines"] = None
        self.review_path.write_text(json.dumps(self.submission))
        with redirect_stdout(StringIO()):
            self.assertEqual(review.main(args), 1)
        self.review_path.write_text("{}")
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
            review.main(args)
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(self.manifest.read_bytes(), original)

    def second_review(self):
        second = deepcopy(self.submission)
        second["reviewer_id"] = "synthetic-second-reviewer"
        return second

    def panel(self, *others):
        return review.compare_panel(self.root, [self.submission, *others], self.manifest)

    def test_panel_unanimity_is_not_adjudication(self):
        second = self.second_review()
        with patch.object(historical, "analyze_ast", side_effect=AssertionError("analysis forbidden")):
            report = self.panel(second)
        self.assertEqual(report["schema"], review.PANEL_SCHEMA)
        self.assertEqual(report["label_status"], historical.LABEL_STATUS)
        self.assertEqual(report["independence"], "self_attested_not_verified")
        self.assertEqual(report["state_counts"], {
            "unanimous_agreement": 2, "unanimous_disagreement": 0,
            "conflict": 0, "undecidable": 0,
        })
        self.assertEqual(report["observations"][0]["unanimous_lines"], [2])
        self.assertEqual(report["observations"][1]["unanimous_lines"], [])
        reverse = review.compare_panel(self.root, [second, self.submission], self.manifest)
        self.assertEqual(report, reverse)

    def test_panel_unanimous_differing_labels_do_not_replace_provisional(self):
        second = self.second_review()
        self.submission["revisions"][0]["lines"] = []
        second["revisions"][0]["lines"] = []
        original = self.manifest.read_bytes()
        report = self.panel(second)
        row = report["observations"][0]
        self.assertEqual(row["state"], "unanimous_disagreement")
        self.assertEqual(row["unanimous_lines"], [])
        self.assertEqual(row["provisional_lines"], [2])
        self.assertEqual(self.manifest.read_bytes(), original)

    def test_panel_conflict_even_with_majority_and_undecidable(self):
        second = self.second_review()
        second["revisions"][0]["lines"] = []
        third = self.second_review()
        third["reviewer_id"] = "synthetic-third-reviewer"
        fourth = self.second_review()
        fourth["reviewer_id"] = "synthetic-fourth-reviewer"
        fourth["revisions"][0]["lines"] = None
        row = self.panel(second, third, fourth)["observations"][0]
        self.assertEqual(row["state"], "conflict")
        self.assertIsNone(row["unanimous_lines"])
        self.assertEqual(row["decided_reviewers"], 3)
        self.assertEqual(row["undecidable_reviewers"], 1)
        self.assertEqual(len(row["judgments"]), 4)
        self.assertTrue(all(judgment["rationale"] for judgment in row["judgments"]))

    def test_panel_undecidable_blocks_unanimity(self):
        second = self.second_review()
        second["revisions"][0]["lines"] = None
        report = self.panel(second)
        row = report["observations"][0]
        self.assertEqual(row["state"], "undecidable")
        self.assertIsNone(row["unanimous_lines"])
        self.submission["revisions"][0]["lines"] = None
        row = self.panel(second)["observations"][0]
        self.assertEqual(row["state"], "undecidable")
        self.assertEqual(row["decided_reviewers"], 0)

    def test_panel_duplicate_ids_rejected_case_insensitively(self):
        second = self.second_review()
        second["reviewer_id"] = "  " + self.submission["reviewer_id"].upper() + " "
        with self.assertRaisesRegex(ValueError, "Duplicate reviewer ID"):
            self.panel(second)

    def test_panel_requires_every_submission_valid(self):
        second = self.second_review()
        second["rules_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "Stale or modified"):
            self.panel(second)
        second = self.second_review()
        second["revisions"][0]["lines"] = [999]
        with self.assertRaisesRegex(ValueError, "Invalid review line"):
            self.panel(second)
        second = self.second_review()
        second["attests_independent"] = False
        with self.assertRaisesRegex(ValueError, "attestation"):
            self.panel(second)

    def test_panel_size_limits(self):
        with self.assertRaisesRegex(ValueError, "Panel requires"):
            self.panel()
        with self.assertRaisesRegex(ValueError, "Panel requires"):
            self.panel(*[self.second_review() for _ in range(review.MAX_REVIEWERS)])

    def test_cli_panel_exit_codes(self):
        second_path = self.root / "second.json"
        self.review_path.write_text(json.dumps(self.submission))
        second = self.second_review()
        second_path.write_text(json.dumps(second))
        args = ["--sources", str(self.root), "--manifest", str(self.manifest),
                "--review", str(self.review_path), "--review", str(second_path)]
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(review.main(args), 0)
        self.assertEqual(json.loads(output.getvalue())["schema"], review.PANEL_SCHEMA)
        second["revisions"][0]["lines"] = []
        second_path.write_text(json.dumps(second))
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(review.main(args), 1)
        self.assertEqual(json.loads(output.getvalue())["state_counts"]["conflict"], 1)
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
            review.main(args + ["--review", str(self.review_path)])
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
