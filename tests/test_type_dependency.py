import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from codeaudit.application.dependency_audit import audit_inventory
from codeaudit.infrastructure.advisories import parse_advisories, read_pins
from codeaudit.infrastructure.static_tools import parse_mypy
from tests.harness_helpers import verify
from codeaudit.domain.models import Report, Severity


class TypeDependencyTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.report = Report((), (), 1, Severity.HIGH)

    def test_mypy_parser(self):
        findings = parse_mypy("source/a.py:1: error: private data [assignment]\n",
                              self.root, {"a.py"})
        self.assertEqual(findings[0].rule, "MYPY-assignment")
        self.assertNotIn("private data", repr(findings))

    @unittest.skipUnless(importlib.util.find_spec("mypy"), "Install verification extra")
    def test_real_mypy(self):
        (self.root / "a.py").write_text("value: int = 'wrong'\n", encoding="utf-8")
        (self.root / "mypy.ini").write_text("[mypy]\nignore_errors=True\n")
        report = verify(self.root, Severity.HIGH, False, ("mypy",))
        self.assertFalse(report.errors, report.errors)
        self.assertIn("MYPY-assignment", {f.rule for f in report.findings})
        self.assertEqual(report.exit_code, 1)

    def test_pins(self):
        (self.root / "req.txt").write_text("# comment\nFoo_Bar==1.2.3\n")
        self.assertEqual(read_pins(self.root, "req.txt"), {"foo-bar": "1.2.3"})

    def test_reject_unsafe_inventory(self):
        for content in ("-r other.txt", "foo @ https://example.com/a", "foo>=1",
                        "foo==1\nFOO==2", "foo==1; python_version > '3'"):
            with self.subTest(content=content):
                (self.root / "req.txt").write_text(content)
                with self.assertRaises(ValueError):
                    read_pins(self.root, "req.txt")

    def test_advisory(self):
        data = {"dependencies": [{"name": "foo", "version": "1.2",
                                  "vulns": [{"id": "PYSEC-2024-1"}]}]}
        findings = parse_advisories(json.dumps(data), {"foo": "1.2"}, "req.txt")
        self.assertEqual(findings[0].rule, "DEP-PYSEC-2024-1")

    def test_incomplete_evidence(self):
        for rows in ([], [{"name": "foo", "skip_reason": "unknown"}],
                     [{"name": "foo", "version": "9", "vulns": []}]):
            with self.assertRaises(ValueError):
                parse_advisories(json.dumps({"dependencies": rows}), {"foo": "1.2"}, "req.txt")

    def test_lookup_failure_blocks_gate(self):
        (self.root / "req.txt").write_text("foo==1.2")
        def failing_lookup(pins, path):
            raise ValueError("network")
        report = audit_inventory(self.report, self.root, "req.txt", read_pins, failing_lookup)
        self.assertEqual(report.exit_code, 2)
        self.assertEqual(dict(report.engine_status)["pip-audit"], "incomplete")

    def test_clean_lookup(self):
        (self.root / "req.txt").write_text("foo==1.2")
        report = audit_inventory(self.report, self.root, "req.txt", read_pins, lambda pins, path: [])
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(dict(report.engine_status)["pip-audit"], "completed")
