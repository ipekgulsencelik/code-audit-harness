"""Mutation presentation is opt-in and cannot alter the audit verdict."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from codeaudit.domain.history import History
from codeaudit.domain.models import Report, Severity
from codeaudit.presentation.html_report import render_html
from codeaudit.presentation.mutation_summary import Counts, parse_summary
from scripts import mutation_dashboard


class MutationDashboardTest(unittest.TestCase):
    def setUp(self):
        self.report = Report((), (), 1, Severity.HIGH)
        self.data: dict = {"version": 1, "profiles": {
            "budget": {"killed": 12, "survived": 0},
            "evidence": {"killed": 51, "survived": 1},
            "verdict": {"killed": 3, "survived": 0}}}

    def test_weighted_score_is_optional(self):
        summary = parse_summary(json.dumps(self.data).encode())
        self.assertNotIn("CodeAudit mutation testing", render_html(self.report))
        for history in (None, History((), "First run")):
            page = render_html(self.report, history=history, mutations=summary)
            self.assertIn("98.51%", page)
            self.assertIn("66/67", page)
            self.assertIn("<h1>PASS</h1>", page)

    def test_invalid_input(self):
        for data in (b"[]", b"{}", b" " * 4097, b"not JSON"):
            with self.assertRaises(ValueError):
                parse_summary(data)
        for count in (True, -1, 65, 0, "<script>"):
            self.data["profiles"]["budget"]["killed"] = count
            with self.assertRaises(ValueError):
                parse_summary(json.dumps(self.data).encode())

    def test_incomplete_run_preserves_details_without_combined_score(self):
        good = {"score": 0.5, "killed": 1, "survived": 1}
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as log:
            directory = Path(tmp) / "output"
            with patch.object(mutation_dashboard, "collect", side_effect=[good, {"score": None}] + [good] * 4):
                self.assertEqual(mutation_dashboard.main(directory), 2)
            self.assertIn("Combined | Incomplete", log.getvalue())
            self.assertTrue((directory / "budget.json").exists())
            summary = parse_summary((directory / "summary.json").read_bytes())
            self.assertIsNone(summary.overall)
            self.assertIn("Incomplete · N/A", render_html(self.report, mutations=summary))

    def test_extended_dashboard_requires_all_six_profiles(self):
        self.data["version"] = 2
        with self.assertRaises(ValueError):
            parse_summary(json.dumps(self.data).encode())
        for name, count in (("solid", 4), ("ast", 3), ("quality", 7)):
            self.data["profiles"][name] = {"killed": count, "survived": 0}
        summary = parse_summary(json.dumps(self.data).encode())
        page = render_html(self.report, mutations=summary)
        for value in ("80/81", "98.77%", "SOLID · client", "AST · mutable", "Maintainability · nesting"):
            self.assertIn(value, page)
        self.data["version"] = 1
        with self.assertRaises(ValueError):
            parse_summary(json.dumps(self.data).encode())


    def test_exact_size_and_count_limits(self):
        self.data["profiles"]["budget"] = {"killed": 0, "survived": 64}
        payload = json.dumps(self.data).encode()
        padded = payload.ljust(4096, b" ")
        summary = parse_summary(padded)
        self.assertEqual(summary.rows[1], Counts(0, 64))
        with self.assertRaisesRegex(ValueError, "Oversized mutation summary"):
            parse_summary(padded + b" ")
        self.data["profiles"]["budget"]["killed"] = 1
        with self.assertRaisesRegex(ValueError, "Invalid mutation counts"):
            parse_summary(json.dumps(self.data).encode())

    def test_profile_shape_and_count_types_are_validated_separately(self):
        for version in (True, 0, 3, 1.0, "1", None):
            with self.subTest(version=version):
                document = {**self.data, "version": version}
                with self.assertRaisesRegex(ValueError, "Invalid mutation summary"):
                    parse_summary(json.dumps(document).encode())
        profiles = dict(self.data["profiles"])
        del profiles["budget"]
        for invalid in (profiles, {**self.data["profiles"], "unknown": None}):
            with self.subTest(profiles=invalid):
                with self.assertRaisesRegex(ValueError, "Invalid mutation profiles"):
                    parse_summary(json.dumps({**self.data, "profiles": invalid}).encode())
        invalid_entries: tuple[object, ...] = (
            [], {"killed": 1}, {"killed": 1, "survived": 0, "extra": 0},
            {"killed": 1, "survived": False}, {"killed": 1, "survived": 0.0},
            {"killed": 0, "survived": 0},
        )
        for entry in invalid_entries:
            with self.subTest(entry=entry):
                profiles = {**self.data["profiles"], "budget": entry}
                with self.assertRaisesRegex(ValueError, "Invalid mutation counts"):
                    parse_summary(json.dumps({**self.data, "profiles": profiles}).encode())

    def test_profile_order_is_canonical_and_null_is_incomplete(self):
        profiles = {"verdict": None, "budget": {"survived": 0, "killed": 3},
                    "evidence": {"survived": 1, "killed": 2}}
        summary = parse_summary(json.dumps({**self.data, "profiles": profiles}).encode())
        self.assertEqual(summary.rows, (Counts(2, 1), Counts(3, 0), None))
        self.assertEqual(list(summary.table()), [("Review evidence", Counts(2, 1)),
                                                ("Review budget", Counts(3, 0)),
                                                ("Report verdict", None), ("Combined", None)])
        self.assertIsNone(summary.overall)
