"""Test-only shortcuts over the layered API (no production compatibility layer)."""
from functools import partial
from pathlib import Path

from codeaudit.application.git_audit import audit_git
from codeaudit.application.snapshot_audit import SnapshotAuditOptions, audit_snapshot
from codeaudit.application.source_audit import audit_sources
from codeaudit.application.verification import EngineRegistry
from codeaudit.bootstrap import default_registry
from codeaudit.domain.ast_rules import RuleStrategy, analyze_ast, default_strategies
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.module_graph import GraphPolicy
from codeaudit.infrastructure.git_reader import GitReader
from codeaudit.infrastructure.snapshot import temporary_snapshot
from codeaudit.infrastructure.source_provider import FilesystemSourceProvider
from codeaudit.infrastructure.static_tools import parse_bandit, parse_mypy, parse_ruff

PARSERS = {"ruff": parse_ruff, "bandit": parse_bandit, "mypy": parse_mypy}


def analyze(source: str, path: str, design_checks: bool = False,
            *, extra_strategies: tuple[RuleStrategy, ...] = ()) -> list[Finding]:
    """Built-in (and optional design) rules on one source string."""
    return analyze_ast(source, path, default_strategies(design_checks) + extra_strategies)


def scan(root: Path, fail_on: Severity = Severity.HIGH, require_tests: bool = False,
         design_checks: bool = False, *, provider=None) -> Report:
    """Directory audit with built-in rules only."""
    return audit_sources(FilesystemSourceProvider(root) if provider is None else provider,
                         fail_on, require_tests, design_checks)


def verify(root: Path, severity: Severity, require_tests: bool, engines: tuple[str, ...],
           design_checks: bool = False, graph_policy: GraphPolicy | None = None,
           *, registry: EngineRegistry | None = None) -> Report:
    """Snapshot audit with the selected engines and optional graph policy."""
    options = SnapshotAuditOptions(severity=severity, require_tests=require_tests,
                                   engines=engines, design_checks=design_checks, graph_policy=graph_policy)
    return audit_snapshot(root, options, snapshot_factory=temporary_snapshot,
                          registry=default_registry() if registry is None else registry)


def scan_git(root: Path, base_ref: str, fail_on: Severity = Severity.HIGH,
             design_checks: bool = False, *, reader_factory=None,
             trust_owner: bool = False, allow_no_python_changes: bool = False) -> Report:
    """Git diff audit with the real reader unless a fake factory is given."""
    if reader_factory is None:
        reader_factory = partial(GitReader, trust_owner=trust_owner)
    return audit_git(root, base_ref, fail_on, design_checks, reader_factory,
                     allow_no_python_changes)


def parse(engine: str, output: str, cwd: Path, files: set[str]) -> list[Finding]:
    """Parse one engine's raw output."""
    return PARSERS[engine](output, cwd, files)
