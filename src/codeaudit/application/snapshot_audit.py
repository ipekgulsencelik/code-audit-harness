"""Audit an isolated snapshot with built-in rules, engines and the module graph."""
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Iterator

from ..domain.ast_rules import RuleStrategy
from ..domain.models import Report, Severity
from ..domain.module_graph import GraphPolicy
from ..domain.ports import EngineError, SnapshotFactory, SourceError, SourceFile
from .graph_audit import merge_graph
from .source_audit import audit_sources
from .verification import EngineRegistry, run_verification


@dataclass(frozen=True)
class EntrySource:
    """Replays entries that were already read once from the snapshot."""
    items: tuple[SourceFile | SourceError, ...]

    def entries(self) -> Iterator[SourceFile | SourceError]:
        """Yield the recorded entries in their original order."""
        yield from self.items


def _graph_sources(entries: EntrySource) -> dict[str, bytes] | None:
    """Only supply graph analysis with a completely readable snapshot."""
    if not all(isinstance(item, SourceFile) for item in entries.items):
        return None
    return {item.path: item.data for item in entries.items if isinstance(item, SourceFile)}


def _snapshot_failure(exc: EngineError | OSError, severity: Severity, engines: tuple[str, ...],
                      graph_policy: GraphPolicy | None) -> Report:
    """Mark every requested evidence source incomplete after a snapshot failure."""
    names = ("builtin", *dict.fromkeys(engines), *(("module-graph",) if graph_policy is not None else ()))
    # EngineError messages are harness-authored (with relative paths); OS
    # error text can contain absolute local paths, so only its type is kept.
    detail = str(exc) if isinstance(exc, EngineError) and str(exc) else type(exc).__name__
    return Report((), (f"Cannot build Python snapshot: {detail}",),
                  0, severity, scope="python-snapshot",
                  engine_status=tuple((name, "incomplete") for name in names))


@dataclass(frozen=True, kw_only=True)
class SnapshotAuditOptions:
    """Selected audit settings, separate from injected snapshot and engine services."""
    severity: Severity
    require_tests: bool
    engines: tuple[str, ...]
    design_checks: bool
    graph_policy: GraphPolicy | None


def audit_snapshot(root: Path, options: SnapshotAuditOptions, *,
                   snapshot_factory: SnapshotFactory, registry: EngineRegistry,
                   strategies: tuple[RuleStrategy, ...] | None = None) -> Report:
    """Audit one snapshot with built-in rules, selected engines and the module graph.

    A snapshot that cannot be built yields an incomplete report for every
    selected evidence source.
    """
    for engine in options.engines:
        registry.get(engine)
    try:
        with snapshot_factory(root) as snap:
            entries = EntrySource(tuple(snap.provider.entries()))
            report = audit_sources(entries, options.severity, options.require_tests,
                                   options.design_checks, strategies=strategies)
            report = run_verification(replace(report, scope="python-snapshot"), snap.context,
                                      registry, options.engines)
            if options.graph_policy is None:
                return report
            return merge_graph(report, _graph_sources(entries), options.graph_policy,
                               design_checks=options.design_checks)
    except (EngineError, OSError) as exc:
        return _snapshot_failure(exc, options.severity, options.engines, options.graph_policy)
