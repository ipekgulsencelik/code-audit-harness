"""Contracts for single-place rule registration, ordering and option checks."""
import importlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from codeaudit.application.audit import (
    DIRECTORY_MODE_CONSTRAINTS, GIT_MODE_CONSTRAINTS, AuditRequest, InvalidAuditRequest,
)
from codeaudit.application.source_audit import checked_source, safe_python_path
from codeaudit.domain.ast_rules import DEFAULT_STRATEGIES, NodeRule, SqlVariableRule, node_rule
from codeaudit.domain.models import Finding, Severity, ordered
from codeaudit.domain.ports import SourceError, SourceFile
from codeaudit.domain.rule_catalog import RULES


class RuleRegistrationTest(unittest.TestCase):
    def test_default_rules_come_from_registrations(self):
        node_rules = [rule for rule in DEFAULT_STRATEGIES if isinstance(rule, NodeRule)]
        keys = [rule.key for rule in node_rules]
        self.assertEqual(keys, ["dynamic", "shell", "pickle", "tls", "sql", "secret", "except", "assert"])
        self.assertTrue(all(rule.key in RULES for rule in node_rules))
        self.assertIn(SqlVariableRule(), DEFAULT_STRATEGIES)

    def test_unknown_key_is_rejected(self):
        with self.assertRaises(ValueError):
            node_rule("no-such-rule")

    def test_duplicate_key_is_rejected(self):
        with self.assertRaises(ValueError):
            node_rule("dynamic")


class OrderingTest(unittest.TestCase):
    def test_single_report_order(self):
        low = Finding("B", Severity.LOW, "a.py", 1, "m", "r")
        high_b = Finding("A", Severity.HIGH, "b.py", 1, "m", "r")
        high_a = Finding("Z", Severity.HIGH, "a.py", 9, "m", "r")
        self.assertEqual(ordered([low, high_b, high_a]), (high_a, high_b, low))


class OptionConstraintTest(unittest.TestCase):
    def test_every_directory_constraint(self):
        for field, message in DIRECTORY_MODE_CONSTRAINTS:
            with self.subTest(field=field):
                with self.assertRaisesRegex(InvalidAuditRequest, message):
                    AuditRequest(Path("."), **{field: True}).validate()

    def test_every_git_constraint(self):
        values = {"graph_policy": Path("p.json"), "dependency_lock": "r.txt",
                  "engines": ("ruff",), "require_tests": True}
        for field, message in GIT_MODE_CONSTRAINTS:
            with self.subTest(field=field):
                with self.assertRaisesRegex(InvalidAuditRequest, message):
                    AuditRequest(Path("."), git_base="main", **{field: values[field]}).validate()

    def test_valid_requests(self):
        AuditRequest(Path("."), git_base="main", git_trust_owner=True,
                     allow_no_python_changes=True).validate()
        AuditRequest(Path("."), engines=("ruff",), require_tests=True).validate()


class SourceValidationTest(unittest.TestCase):
    def test_safe_python_path(self):
        self.assertTrue(safe_python_path("pkg/a.py"))
        for name in ("", "/a.py", "../a.py", "./a.py", "a.txt", "a//b.py"):
            with self.subTest(name=name):
                self.assertFalse(safe_python_path(name))

    def test_checked_source(self):
        entry = SourceFile("a.py", b"x = 1")
        self.assertIs(checked_source(entry, set()), entry)
        self.assertIsInstance(checked_source(entry, {"a.py"}), str)
        self.assertEqual(checked_source(SourceError("boom"), set()), "boom")


class FacadeCompositionTest(unittest.TestCase):
    def test_engines_facade_builds_no_registry_on_import(self):
        sys.modules.pop("codeaudit.engines", None)
        with patch("codeaudit.bootstrap.default_registry") as factory:
            module = importlib.import_module("codeaudit.engines")
            factory.assert_not_called()
            module.ENGINES
            factory.assert_called_once()
        sys.modules.pop("codeaudit.engines", None)
        self.assertEqual(importlib.import_module("codeaudit.engines").ENGINES, ("ruff", "bandit", "mypy"))


if __name__ == "__main__":
    unittest.main()
