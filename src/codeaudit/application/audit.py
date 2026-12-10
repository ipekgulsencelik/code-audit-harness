"""Audit request validation and application-level workflow."""
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from ..domain.models import Report, Severity


class InvalidAuditRequest(ValueError):
    """Incompatible or unsupported user-selected audit options."""


@dataclass(frozen=True)
class AuditRequest:
    root: Path
    severity: Severity = Severity.HIGH
    require_tests: bool = False
    git_base: str | None = None
    engines: tuple[str, ...] = ()
    dependency_lock: str | None = None
    design_checks: bool = False
    graph_policy: Path | None = None
    git_trust_owner: bool = False
    allow_no_python_changes: bool = False

    def validate(self) -> None:
        if self.git_base is None:
            if self.git_trust_owner:
                raise InvalidAuditRequest("--git-trust-owner requires --git-base")
            if self.allow_no_python_changes:
                raise InvalidAuditRequest("--allow-no-python-changes requires --git-base")
        else:
            if self.graph_policy is not None:
                raise InvalidAuditRequest("--graph-policy requires directory mode")
            if self.dependency_lock is not None:
                raise InvalidAuditRequest("--dependency-lock requires directory mode")
            if self.engines:
                raise InvalidAuditRequest("--engine currently requires directory mode")
            if self.require_tests:
                raise InvalidAuditRequest("--require-tests requires a directory-wide scan; incompatible with --git-base")


class DirectoryAudit(Protocol):
    def run(self, request: AuditRequest) -> Report:
        ...


class GitAudit(Protocol):
    def run(self, request: AuditRequest) -> Report:
        ...


class DependencyAudit(Protocol):
    def run(self, report: Report, root: Path, relative: str) -> Report:
        ...


@dataclass(frozen=True)
class AuditService:
    directory: DirectoryAudit
    git: GitAudit
    dependencies: DependencyAudit
    engine_names: tuple[str, ...]

    def execute(self, request: AuditRequest) -> Report:
        request.validate()
        if any(name not in self.engine_names for name in request.engines):
            raise InvalidAuditRequest("Unknown verification engine.")
        adapter = self.git if request.git_base is not None else self.directory
        report = adapter.run(request)
        if request.dependency_lock is not None:
            report = self.dependencies.run(report, request.root, request.dependency_lock)
        return report
