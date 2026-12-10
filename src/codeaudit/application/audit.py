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
        constraints = DIRECTORY_MODE_CONSTRAINTS if self.git_base is None else GIT_MODE_CONSTRAINTS
        for field, message in constraints:
            if getattr(self, field):
                raise InvalidAuditRequest(message)


# Options a mode does not support, checked in order; add a row for a new option.
DIRECTORY_MODE_CONSTRAINTS: tuple[tuple[str, str], ...] = (
    ("git_trust_owner", "--git-trust-owner requires --git-base"),
    ("allow_no_python_changes", "--allow-no-python-changes requires --git-base"),
)
GIT_MODE_CONSTRAINTS: tuple[tuple[str, str], ...] = (
    ("graph_policy", "--graph-policy requires directory mode"),
    ("dependency_lock", "--dependency-lock requires directory mode"),
    ("engines", "--engine currently requires directory mode"),
    ("require_tests", "--require-tests requires a directory-wide scan; incompatible with --git-base"),
)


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
