"""Production composition contracts: preserve concrete defaults and injection."""
from typing import cast
import unittest
from unittest.mock import patch

from codeaudit import bootstrap
from codeaudit.domain.ast_rules import default_strategies
from codeaudit.domain.ports import ProcessResult
from codeaudit.infrastructure.advisories import read_pins
from codeaudit.infrastructure.audit_adapters import LocalDirectoryAudit
from codeaudit.infrastructure.dependency_audit_adapter import PinnedDependencyAudit
from codeaudit.infrastructure.git_audit_adapter import LocalGitAudit
from codeaudit.infrastructure.git_reader import GitReader
from codeaudit.infrastructure.graph_policy import load_policy_evidence
from codeaudit.infrastructure.process import LocalProcessRunner
from codeaudit.infrastructure.snapshot import temporary_snapshot
from codeaudit.infrastructure.source_provider import FilesystemSourceProvider
from codeaudit.infrastructure.static_tools import (
    StaticTool, mypy_setup, parse_bandit, parse_mypy, parse_ruff,
)


class FakeRunner:
    def run(self, module, args, cwd):
        return ProcessResult(0, "")


class BootstrapTest(unittest.TestCase):
    def test_registry_preserves_order_arguments_and_parsers(self):
        runner = FakeRunner()
        registry = bootstrap.default_registry(runner)
        self.assertEqual(registry.names, ("ruff", "bandit", "mypy"))
        expected = (
            ("ruff", ("check", "--isolated", "--no-cache", "--no-fix",
                      "--ignore-noqa", "--output-format", "json",
                      "--select", "E4,E7,E9,F", "source"), parse_ruff, False, None),
            ("bandit", ("-r", "source", "-f", "json", "-q", "--ignore-nosec"),
             parse_bandit, False, None),
            ("mypy", ("--no-site-packages", "--no-incremental",
                      "--check-untyped-defs", "--no-error-summary", "--no-color-output",
                      "--no-pretty", "--show-error-codes"), parse_mypy, True, mypy_setup),
        )
        for name, args, parser, explicit, setup in expected:
            with self.subTest(name=name):
                self.assertEqual(registry.get(name), StaticTool(
                    name, args, parser, runner, explicit_files=explicit, setup=setup))

    def test_default_runners_have_separate_timeout_contracts(self):
        registry = bootstrap.default_registry()
        tools = tuple(cast(StaticTool, registry.get(name)) for name in registry.names)
        static_runner = cast(LocalProcessRunner, tools[0].runner)
        advisory_runner = cast(LocalProcessRunner, bootstrap.default_advisory_runner())
        self.assertIsInstance(static_runner, LocalProcessRunner)
        self.assertIsInstance(advisory_runner, LocalProcessRunner)
        self.assertEqual(static_runner.timeout, 60)
        self.assertEqual(advisory_runner.timeout, 120)
        self.assertEqual(bootstrap.ADVISORY_TIMEOUT, 120)
        self.assertEqual(static_runner.max_output, advisory_runner.max_output)
        self.assertTrue(all(tool.runner is static_runner for tool in tools))
        self.assertIsNot(static_runner, advisory_runner)

    def test_service_wires_production_adapters_and_shared_registry(self):
        service = bootstrap.default_audit_service()
        directory = cast(LocalDirectoryAudit, service.directory)
        git = cast(LocalGitAudit, service.git)
        dependencies = cast(PinnedDependencyAudit, service.dependencies)
        self.assertIsInstance(directory, LocalDirectoryAudit)
        self.assertIsInstance(git, LocalGitAudit)
        self.assertIsInstance(dependencies, PinnedDependencyAudit)
        self.assertEqual(service.engine_names, directory.runner.registry.names)
        self.assertIs(directory.runner.rules, default_strategies)
        self.assertIs(directory.runner.snapshot_factory, temporary_snapshot)
        self.assertIs(directory.runner.source_provider, FilesystemSourceProvider)
        self.assertIs(directory.policy_loader, load_policy_evidence)
        self.assertIs(git.rules, default_strategies)
        self.assertIs(git.reader_factory, GitReader)
        self.assertIs(dependencies.reader, read_pins)
        self.assertIsInstance(dependencies.runner, LocalProcessRunner)

    def test_root_respects_injected_factory_results(self):
        registry = bootstrap.default_registry(FakeRunner())
        advisory_runner = FakeRunner()
        with (patch.object(bootstrap, "default_registry", return_value=registry) as engines,
              patch.object(bootstrap, "default_advisory_runner",
                           return_value=advisory_runner) as advisory):
            service = bootstrap.default_audit_service()
        engines.assert_called_once_with()
        advisory.assert_called_once_with()
        self.assertIs(cast(LocalDirectoryAudit, service.directory).runner.registry, registry)
        self.assertEqual(service.engine_names, registry.names)
        self.assertIs(cast(PinnedDependencyAudit, service.dependencies).runner, advisory_runner)


if __name__ == "__main__":
    unittest.main()
