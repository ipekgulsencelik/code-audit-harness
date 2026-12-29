import contextlib
from dataclasses import replace
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock

from codeaudit.application.audit import (
    AuditRequest, AuditService, DirectoryAuditRequest, GitAuditRequest, InvalidAuditRequest,
)
from codeaudit.cli import main
from codeaudit.domain.models import Report, Severity
from codeaudit.presentation.formatters import render_report


class AuditUseCaseTest(unittest.TestCase):
    def setUp(self):
        self.report = Report((), (), 1, Severity.HIGH)
        self.directory = Mock()
        self.directory.run.return_value = self.report
        self.git = Mock()
        self.git.run.return_value = self.report
        self.dependencies = Mock()
        self.dependencies.run.return_value = self.report
        self.service = AuditService(self.directory, self.git, self.dependencies, ("ruff",))
        self.root = Path("project")

    def test_directory_dispatch(self):
        request = AuditRequest(self.root, engines=("ruff",), design_checks=True)
        self.assertIs(self.service.execute(request), self.report)
        self.directory.run.assert_called_once_with(
            DirectoryAuditRequest(self.root, engines=("ruff",), design_checks=True))
        self.git.run.assert_not_called()
        self.dependencies.run.assert_not_called()

    def test_git_dispatch(self):
        request = AuditRequest(self.root, git_base="HEAD~1", git_trust_owner=True)
        self.service.execute(request)
        self.git.run.assert_called_once_with(GitAuditRequest(self.root, "HEAD~1", trust_owner=True))
        self.directory.run.assert_not_called()

    def test_dependency_stage_receives_report(self):
        request = AuditRequest(self.root, dependency_lock="pins.txt")
        self.service.execute(request)
        self.dependencies.run.assert_called_once_with(self.report, self.root, "pins.txt")


    def test_missing_policy_pin_evidence_blocks_dependency_stage(self):
        request = AuditRequest(self.root, graph_policy=Path("policy.json"),
                               graph_policy_sha256="a" * 64, dependency_lock="pins.txt")
        for report in (self.report, replace(self.report, graph_policy_sha256="a" * 64),
                       replace(self.report, graph_policy_sha256="b" * 64,
                               graph_policy_pin_verified=True)):
            with self.subTest(report=report):
                self.directory.run.return_value = report
                result = self.service.execute(request)
                self.assertEqual(result.exit_code, 2)
                self.assertFalse(result.graph_policy_pin_verified)
                self.assertIsNone(result.graph_policy_sha256)
                self.assertEqual(dict(result.engine_status),
                                 {"module-graph": "incomplete", "pip-audit": "incomplete"})
        self.dependencies.run.assert_not_called()

    def test_verified_policy_pin_allows_dependency_stage(self):
        pin = "a" * 64
        report = replace(self.report, graph_policy_sha256=pin, graph_policy_pin_verified=True)
        self.directory.run.return_value = report
        self.service.execute(AuditRequest(self.root, graph_policy=Path("policy.json"),
                                          graph_policy_sha256=pin, dependency_lock="pins.txt"))
        self.dependencies.run.assert_called_once_with(report, self.root, "pins.txt")

    def test_invalid_combinations_do_not_invoke_adapters(self):
        for options in ({"graph_policy": Path("policy.json")}, {"dependency_lock": "pins.txt"},
                        {"engines": ("ruff",)}, {"require_tests": True}):
            with self.subTest(options=options), self.assertRaises(InvalidAuditRequest):
                self.service.execute(AuditRequest(self.root, git_base="HEAD", **options))
        self.directory.run.assert_not_called()
        self.git.run.assert_not_called()
        self.dependencies.run.assert_not_called()

    def test_unknown_engine_rejected(self):
        with self.assertRaises(InvalidAuditRequest):
            self.service.execute(AuditRequest(self.root, engines=("unknown",)))
        self.directory.run.assert_not_called()

    def test_incomplete_report_preserved(self):
        failed = Report((), ("scan unavailable",), 0, Severity.HIGH)
        self.directory.run.return_value = failed
        self.assertEqual(self.service.execute(AuditRequest(self.root)).exit_code, 2)

    def test_cli_injected_service(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = main(["project", "--engine", "ruff", "--format", "json"], service=self.service)
        self.assertEqual(exit_code, 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "pass")
        self.directory.run.assert_called_once_with(DirectoryAuditRequest(self.root, engines=("ruff",)))

    def test_adapters_receive_only_their_mode_options(self):
        self.assertNotIn("git_base", DirectoryAuditRequest.__dataclass_fields__)
        self.assertNotIn("dependency_lock", DirectoryAuditRequest.__dataclass_fields__)
        self.assertNotIn("engines", GitAuditRequest.__dataclass_fields__)
        self.assertNotIn("graph_policy", GitAuditRequest.__dataclass_fields__)

    def test_cli_invalid_request(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            main(["project", "--git-base", "HEAD", "--require-tests"], service=self.service)
        self.assertEqual(error.exception.code, 2)
        self.git.run.assert_not_called()

    def test_formatter_contract(self):
        self.assertEqual(json.loads(render_report(self.report, "json"))["status"], "pass")
        self.assertEqual(json.loads(render_report(self.report, "sarif"))["version"], "2.1.0")
        self.assertEqual(render_report(self.report, "text"), "PASS | files=1 | risk=0/100 | findings=0")
