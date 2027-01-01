"""Adapters that connect the audit use case to concrete sources, Git and tools.

Every collaborator is injected by the composition root (``bootstrap.py``);
this module depends only on application use cases, domain contracts and
infrastructure types, never on the legacy compatibility facades.
"""
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import Callable

from ..application.audit import DirectoryAuditRequest, GitAuditRequest
from ..application.dependency_audit import audit_inventory
from ..application.git_audit import audit_git
from ..application.snapshot_audit import SnapshotAuditOptions, audit_snapshot
from ..application.source_audit import audit_sources
from ..application.verification import EngineRegistry
from ..domain.ast_rules import RuleSet
from ..domain.models import Report
from ..domain.ports import InventoryReader, ProcessRunner, SnapshotFactory, SourceProvider
from .advisories import lookup_advisories
from .git_reader import GitReader
from .graph_policy import LoadedGraphPolicy, PolicyPinMismatch


class LocalDirectoryAudit:
    def __init__(self, registry: EngineRegistry, rules: RuleSet,
                 policy_loader: Callable[[Path, str | None], LoadedGraphPolicy],
                 snapshot_factory: SnapshotFactory,
                 source_provider: Callable[[Path], SourceProvider]):
        self.registry = registry
        self.rules = rules
        self.policy_loader = policy_loader
        self.snapshot_factory = snapshot_factory
        self.source_provider = source_provider

    def _load_policy(self, request: DirectoryAuditRequest) -> LoadedGraphPolicy | None:
        loaded = (self.policy_loader(request.graph_policy, request.graph_policy_sha256)
                  if request.graph_policy is not None else None)
        if (request.graph_policy_sha256 is not None and
                (loaded is None or loaded.sha256 != request.graph_policy_sha256)):
            raise PolicyPinMismatch()
        return loaded

    def run(self, request: DirectoryAuditRequest) -> Report:
        try:
            loaded = self._load_policy(request)
        except PolicyPinMismatch:
            return Report((), ("Trusted graph policy SHA-256 mismatch.",), 0, request.severity,
                          engine_status=(("module-graph", "incomplete"),))
        except (OSError, ValueError, TypeError, KeyError):
            return Report((), ("Invalid or unreadable trusted graph policy.",), 0, request.severity,
                          engine_status=(("module-graph", "incomplete"),))
        strategies = self.rules(request.design_checks)
        if request.engines or loaded is not None:
            options = SnapshotAuditOptions(severity=request.severity, require_tests=request.require_tests,
                                           engines=request.engines, design_checks=request.design_checks,
                                           graph_policy=loaded.policy if loaded else None)
            report = audit_snapshot(request.root, options, snapshot_factory=self.snapshot_factory,
                                    registry=self.registry, strategies=strategies)
            if loaded is not None:
                return replace(report, graph_policy_sha256=loaded.sha256,
                               graph_policy_pin_verified=request.graph_policy_sha256 is not None)
            return report
        return audit_sources(self.source_provider(request.root), request.severity,
                             request.require_tests, request.design_checks, strategies=strategies)


class LocalGitAudit:
    def __init__(self, rules: RuleSet, reader_factory: Callable[..., GitReader] = GitReader):
        self.rules = rules
        self.reader_factory = reader_factory

    def run(self, request: GitAuditRequest) -> Report:
        return audit_git(request.root, request.base, request.severity, request.design_checks,
                         partial(self.reader_factory, trust_owner=request.trust_owner),
                         request.allow_no_python_changes,
                         strategies=self.rules(request.design_checks))


class PinnedDependencyAudit:
    def __init__(self, runner: ProcessRunner, reader: InventoryReader):
        self.runner = runner
        self.reader = reader

    def run(self, report: Report, root: Path, relative: str) -> Report:
        return audit_inventory(report, root, relative, self.reader,
                               partial(lookup_advisories, runner=self.runner))
