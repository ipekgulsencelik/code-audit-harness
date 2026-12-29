"""Focused, offline contracts for the two additional mutation targets."""
import unittest

from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.review_budget import (
    MAX_REVIEW_CALL_MS, MAX_REVIEW_PROVIDERS, MAX_REVIEW_TOTAL_MS, ReviewBudget,
)


class BudgetTest(unittest.TestCase):
    def test_inclusive_limits(self):
        ReviewBudget(2, 1, 1)
        ReviewBudget(MAX_REVIEW_PROVIDERS, MAX_REVIEW_TOTAL_MS, MAX_REVIEW_CALL_MS)

    def test_each_limit_is_enforced(self):
        for args in ((1, 2, 1), (MAX_REVIEW_PROVIDERS + 1, 2, 1),
                     (2, 0, 1), (2, MAX_REVIEW_TOTAL_MS + 1, 1),
                     (2, 2, 0), (2, 2, 3), (2, MAX_REVIEW_TOTAL_MS, MAX_REVIEW_CALL_MS + 1),
                     (2.0, 2, 1), (2, True, 1), (2, 2, True)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                ReviewBudget(*args)


class VerdictTest(unittest.TestCase):
    def test_threshold_and_incomplete_precedence(self):
        for severity, errors, expected in (
            (Severity.MEDIUM, (), 0), (Severity.MEDIUM, ("missing",), 2),
            (Severity.HIGH, (), 1), (Severity.CRITICAL, ("missing",), 1),
        ):
            with self.subTest(severity=severity, errors=errors):
                finding = Finding("TEST", severity, "example.py", 1, "", "")
                self.assertEqual(Report((finding,), errors, 1, Severity.HIGH).exit_code, expected)
