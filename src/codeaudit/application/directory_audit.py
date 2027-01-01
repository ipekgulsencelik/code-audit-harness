"""Select direct source analysis or a shared snapshot from resolved options."""
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..domain.ast_rules import RuleSet
from ..domain.models import Report
from ..domain.ports import SnapshotFactory, SourceProvider
from .snapshot_audit import SnapshotAuditOptions, audit_snapshot
from .source_audit import audit_sources
from .verification import EngineRegistry


@dataclass(frozen=True)
class DirectoryAuditRunner:
    """Directory analysis pipeline; all I/O and rule selection are injected."""
    registry: EngineRegistry
    rules: RuleSet
    snapshot_factory: SnapshotFactory
    source_provider: Callable[[Path], SourceProvider]

    def run(self, root: Path, options: SnapshotAuditOptions) -> Report:
        strategies = self.rules(options.design_checks)
        if options.engines or options.graph_policy is not None:
            return audit_snapshot(root, options, snapshot_factory=self.snapshot_factory,
                                  registry=self.registry, strategies=strategies)
        return audit_sources(self.source_provider(root), options.severity, options.require_tests,
                             options.design_checks, strategies=strategies)
