"""Backward-compatible entry points; delegate static tool strategy to the registry."""
from pathlib import Path

from .application.snapshot_audit import audit_snapshot
from .application.verification import EngineRegistry
from .bootstrap import default_registry
from .domain.module_graph import GraphPolicy
from .domain.ports import AuditContext, EngineError
from .infrastructure.snapshot import temporary_snapshot
from .infrastructure.static_tools import parse_bandit, parse_mypy, parse_ruff
from .models import Finding, Report, Severity

__all__ = ["ENGINES", "EngineError", "parse", "parse_mypy", "run_engine", "verify"]


ENGINES: tuple[str, ...]  # resolved lazily by __getattr__ below


def __getattr__(name: str):
    # ``ENGINES`` is resolved on access, so importing this facade builds no
    # concrete registry; the composition root stays the only place that does.
    if name == "ENGINES":
        return default_registry().names
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def parse(engine: str, output: str, cwd: Path, files: set[str]) -> list[Finding]:
    # Compatibility API for existing parser clients.
    parsers = {"ruff": parse_ruff, "bandit": parse_bandit, "mypy": parse_mypy}
    return parsers[engine](output, cwd, files)


def run_engine(engine: str, cwd: Path, files: set[str]) -> list[Finding]:
    return list(default_registry().get(engine).analyze(AuditContext(cwd, frozenset(files))))


def verify(root: Path, severity: Severity, require_tests: bool, engines: tuple[str, ...],
           design_checks: bool = False, graph_policy: GraphPolicy | None = None,
           *, registry: EngineRegistry | None = None) -> Report:
    return audit_snapshot(root, severity, require_tests, engines, design_checks, graph_policy,
                          snapshot_factory=temporary_snapshot,
                          registry=default_registry() if registry is None else registry)
