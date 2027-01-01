"""Composition root: the only place that chooses concrete strategies and adapters."""
from .application.audit import AuditService
from .application.directory_audit import DirectoryAuditRunner
from .application.verification import EngineRegistry
from .domain.ast_rules import default_strategies
from .domain.ports import ProcessRunner
from .infrastructure.advisories import read_pins
from .infrastructure.audit_adapters import LocalDirectoryAudit
from .infrastructure.dependency_audit_adapter import PinnedDependencyAudit
from .infrastructure.git_audit_adapter import LocalGitAudit
from .infrastructure.git_reader import GitReader
from .infrastructure.graph_policy import load_policy_evidence
from .infrastructure.process import LocalProcessRunner
from .infrastructure.snapshot import temporary_snapshot
from .infrastructure.source_provider import FilesystemSourceProvider
from .infrastructure.static_tools import StaticTool, parse_ruff, parse_bandit, parse_mypy, mypy_setup

ADVISORY_TIMEOUT = 120


def default_advisory_runner() -> ProcessRunner:
    """Process runner for pip-audit lookups, with the advisory timeout."""
    return LocalProcessRunner(timeout=ADVISORY_TIMEOUT)


def default_registry(runner: ProcessRunner | None = None) -> EngineRegistry:
    """The Ruff, Bandit and mypy engines with their fixed arguments."""
    if runner is None:
        runner = LocalProcessRunner()
    return EngineRegistry((
        StaticTool("ruff", ("check", "--isolated", "--no-cache", "--no-fix",
                            "--ignore-noqa", "--output-format", "json",
                            "--select", "E4,E7,E9,F", "source"), parse_ruff, runner),
        StaticTool("bandit", ("-r", "source", "-f", "json", "-q", "--ignore-nosec"),
                   parse_bandit, runner),
        StaticTool("mypy", ("--no-site-packages", "--no-incremental",
                            "--check-untyped-defs", "--no-error-summary", "--no-color-output",
                            "--no-pretty", "--show-error-codes"),
                   parse_mypy, runner, explicit_files=True, setup=mypy_setup),
    ))


def default_audit_service() -> AuditService:
    """The fully wired AuditService used by the CLI."""
    registry = default_registry()
    return AuditService(
        LocalDirectoryAudit(DirectoryAuditRunner(registry, default_strategies, temporary_snapshot,
                                                FilesystemSourceProvider), load_policy_evidence),
        LocalGitAudit(default_strategies, GitReader),
        PinnedDependencyAudit(default_advisory_runner(), read_pins),
        registry.names,
    )
