"""Adapters for existing directory, Git and dependency scan entry points."""
from ..application.audit import AuditRequest
from ..application.verification import EngineRegistry
from ..domain.models import Report
from ..dependencies import audit_dependencies
from ..engines import verify
from ..git_scan import scan_git
from ..module_graph import load_policy
from ..scanner import scan


class LocalDirectoryAudit:
    def __init__(self, registry: EngineRegistry):
        self.registry = registry

    def run(self, request: AuditRequest) -> Report:
        try:
            policy = load_policy(request.graph_policy) if request.graph_policy is not None else None
        except (OSError, ValueError, TypeError, KeyError):
            return Report((), ("Invalid or unreadable trusted graph policy.",), 0, request.severity,
                          engine_status=(("module-graph", "incomplete"),))
        if request.engines or policy is not None:
            return verify(request.root, request.severity, request.require_tests,
                          request.engines, request.design_checks, policy,
                          registry=self.registry)
        return scan(request.root, request.severity, request.require_tests, request.design_checks)


class LocalGitAudit:
    def run(self, request: AuditRequest) -> Report:
        if request.git_base is None:
            raise ValueError("Git base required.")
        return scan_git(request.root, request.git_base, request.severity, request.design_checks,
                        trust_owner=request.git_trust_owner,
                        allow_no_python_changes=request.allow_no_python_changes)


class PinnedDependencyAudit:
    def run(self, report, root, relative):
        return audit_dependencies(report, root, relative)
