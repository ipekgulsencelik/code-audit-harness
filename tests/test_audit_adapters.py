"""Audit adapter contracts across policy validation, source and snapshot routes."""
from contextlib import nullcontext
from pathlib import Path
import unittest
from unittest.mock import Mock

from codeaudit.application.audit import DirectoryAuditRequest
from codeaudit.application.directory_audit import DirectoryAuditRunner
from codeaudit.application.verification import EngineRegistry
from codeaudit.domain.ast_rules import default_strategies
from codeaudit.domain.models import Severity
from codeaudit.domain.module_graph import GraphPolicy
from codeaudit.domain.ports import AuditContext, Snapshot, SourceFile
from codeaudit.infrastructure.audit_adapters import LocalDirectoryAudit
from codeaudit.infrastructure.graph_policy import LoadedGraphPolicy


class DirectoryAdapterContractTest(unittest.TestCase):
    def setUp(self):
        self.root = Path("unused")
        self.policy_path = Path("trusted.json")
        self.pin = "a" * 64
        self.policy = LoadedGraphPolicy(GraphPolicy("app", "src"), self.pin)
        self.loader = Mock(return_value=self.policy)
        self.rules = Mock(wraps=default_strategies)
        source = SourceFile("src/app/a.py", b"value = 1\n")
        self.provider = Mock()
        self.provider.entries.return_value = (source,)
        self.source = Mock(return_value=self.provider)
        self.snapshot_provider = Mock()
        self.snapshot_provider.entries.return_value = (source,)
        self.context = AuditContext(self.root, frozenset({source.path}))
        self.factory = Mock(return_value=nullcontext(Snapshot(self.context, self.snapshot_provider)))
        self.engine = Mock()
        self.engine.name = "fake"
        self.engine.analyze.return_value = ()
        self.registry = EngineRegistry((self.engine,))
        self.adapter = LocalDirectoryAudit(DirectoryAuditRunner(self.registry, self.rules, self.factory, self.source),
                                           self.loader)

    def test_builtin_route_uses_only_requested_source(self):
        request = DirectoryAuditRequest(self.root, Severity.LOW, require_tests=True, design_checks=True)
        report = self.adapter.run(request)
        self.assertEqual(report.fail_on, Severity.LOW)
        self.assertEqual([finding.rule for finding in report.findings], ["QA001"])
        self.rules.assert_called_once_with(True)
        self.source.assert_called_once_with(self.root)
        self.provider.entries.assert_called_once_with()
        self.loader.assert_not_called()
        self.factory.assert_not_called()
        self.engine.analyze.assert_not_called()

    def test_pinned_policy_and_engines_route_to_single_snapshot(self):
        request = DirectoryAuditRequest(self.root, engines=("fake", "fake"), design_checks=True,
                                        graph_policy=self.policy_path, graph_policy_sha256=self.pin)
        report = self.adapter.run(request)
        self.assertEqual(report.scope, "python-snapshot")
        self.assertEqual(report.graph_policy_sha256, self.pin)
        self.assertTrue(report.graph_policy_pin_verified)
        self.assertEqual(report.engine_status, (("builtin", "completed"), ("fake", "completed"),
                                               ("module-graph", "completed")))
        self.loader.assert_called_once_with(self.policy_path, self.pin)
        self.rules.assert_called_once_with(True)
        self.factory.assert_called_once_with(self.root)
        self.snapshot_provider.entries.assert_called_once_with()
        self.engine.analyze.assert_called_once_with(self.context)
        self.source.assert_not_called()

    def test_injected_loader_cannot_bypass_requested_pin(self):
        request = DirectoryAuditRequest(self.root, graph_policy=self.policy_path, graph_policy_sha256="b" * 64)
        report = self.adapter.run(request)
        self.assertEqual(report.errors, ("Trusted graph policy SHA-256 mismatch.",))
        self.assertEqual(report.exit_code, 2)
        self.assertIsNone(report.graph_policy_sha256)
        self.assertFalse(report.graph_policy_pin_verified)
        self.loader.assert_called_once_with(self.policy_path, "b" * 64)
        self.rules.assert_not_called()
        self.source.assert_not_called()
        self.factory.assert_not_called()
