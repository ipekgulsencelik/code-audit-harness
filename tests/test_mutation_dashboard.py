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
from codeaudit.presentation.mutation_summary import parse_summary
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
