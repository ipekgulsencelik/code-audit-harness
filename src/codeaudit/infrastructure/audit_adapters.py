"""Directory audit adapter: trusted policy loading and evidence pinning."""
from dataclasses import replace
from pathlib import Path
from typing import Callable

from ..application.audit import DirectoryAuditRequest
from ..application.directory_audit import DirectoryAuditRunner
from ..application.snapshot_audit import SnapshotAuditOptions
from ..domain.models import Report
from .graph_policy import LoadedGraphPolicy, PolicyPinMismatch


class LocalDirectoryAudit:
    def __init__(self, runner: DirectoryAuditRunner,
                 policy_loader: Callable[[Path, str | None], LoadedGraphPolicy]):
        self.runner = runner
        self.policy_loader = policy_loader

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
        options = SnapshotAuditOptions(severity=request.severity, require_tests=request.require_tests,
                                       engines=request.engines, design_checks=request.design_checks,
                                       graph_policy=loaded.policy if loaded else None)
        report = self.runner.run(request.root, options)
        if loaded is not None:
            return replace(report, graph_policy_sha256=loaded.sha256,
                           graph_policy_pin_verified=request.graph_policy_sha256 is not None)
        return report
