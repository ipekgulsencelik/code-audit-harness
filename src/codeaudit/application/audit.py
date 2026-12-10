"""Audit request validation and application-level workflow."""
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from ..domain.models import Report, Severity


class InvalidAuditRequest(ValueError):
    """Incompatible or unsupported user-selected audit options."""


@dataclass(frozen=True)
class AuditRequest:
    """User-selected audit options, independent of the CLI."""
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
        """Reject options the selected mode does not support (InvalidAuditRequest)."""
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
    """Audits a directory tree."""
    def run(self, request: AuditRequest) -> Report:
        """Return a report; failures become report errors, never exceptions."""
        ...


class GitAudit(Protocol):
    """Audits the Python files changed between two commits."""
    def run(self, request: AuditRequest) -> Report:
        """Return a report; failures become report errors, never exceptions."""
        ...


class DependencyAudit(Protocol):
    """Adds advisory evidence for a pinned inventory to a report."""
    def run(self, report: Report, root: Path, relative: str) -> Report:
        """Return ``report`` with advisory findings or an incomplete status merged in."""
        ...


@dataclass(frozen=True)
class AuditService:
    """Entry use case: validates a request and routes it to the right audit."""
    directory: DirectoryAudit
    git: GitAudit
    dependencies: DependencyAudit
    engine_names: tuple[str, ...]

    def execute(self, request: AuditRequest) -> Report:
        """Run the audit described by ``request`` and return its report."""
        request.validate()
        if any(name not in self.engine_names for name in request.engines):
            raise InvalidAuditRequest("Unknown verification engine.")
        adapter = self.git if request.git_base is not None else self.directory
        report = adapter.run(request)
        if request.dependency_lock is not None:
            report = self.dependencies.run(report, request.root, request.dependency_lock)
        return report
