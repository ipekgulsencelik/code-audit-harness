"""Contracts for single-place rule registration, ordering and option checks."""
import importlib
from pathlib import Path
import unittest
from typing import Any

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
                    options: dict[str, Any] = {field: True}
                    AuditRequest(Path("."), **options).validate()

    def test_every_git_constraint(self):
        values: dict[str, Any] = {"graph_policy": Path("p.json"), "graph_policy_sha256": "0" * 64,
                  "dependency_lock": "r.txt",
                  "engines": ("ruff",), "require_tests": True}
        for field, message in GIT_MODE_CONSTRAINTS:
            with self.subTest(field=field):
                with self.assertRaisesRegex(InvalidAuditRequest, message):
                    options: dict[str, Any] = {field: values[field]}
                    AuditRequest(Path("."), git_base="main", **options).validate()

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


class FacadeRemovalTest(unittest.TestCase):
    def test_root_compatibility_modules_are_gone(self):
        for name in ("models", "rules", "scanner", "sarif", "engines", "git_scan",
                     "design", "dependencies", "module_graph"):
            with self.subTest(name=name):
                with self.assertRaises(ModuleNotFoundError):
                    importlib.import_module(f"codeaudit.{name}")


if __name__ == "__main__":
    unittest.main()
