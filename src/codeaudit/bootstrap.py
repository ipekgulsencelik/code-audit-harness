"""Composition root: the only place that wires default static tool strategies."""
from .application.verification import EngineRegistry
from .domain.ports import ProcessRunner
from .infrastructure.process import LocalProcessRunner
from .infrastructure.static_tools import StaticTool, parse_ruff, parse_bandit, parse_mypy, mypy_setup


def default_registry(runner: ProcessRunner | None = None) -> EngineRegistry:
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


def default_audit_service():
    # Lazy import keeps the legacy engines facade (which imports this module)
    # compatible while its snapshot orchestration is migrated.
    from .application.audit import AuditService
    from .infrastructure.audit_adapters import LocalDirectoryAudit, LocalGitAudit, PinnedDependencyAudit

    registry = default_registry()
    return AuditService(LocalDirectoryAudit(registry), LocalGitAudit(),
                        PinnedDependencyAudit(), registry.names)
