"""Audit request validation and application-level workflow."""
from dataclasses import dataclass, replace
from pathlib import Path
import re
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
    graph_policy_sha256: str | None = None

    def validate(self) -> None:
        """Reject options the selected mode does not support (InvalidAuditRequest)."""
        constraints = DIRECTORY_MODE_CONSTRAINTS if self.git_base is None else GIT_MODE_CONSTRAINTS
        for field, message in constraints:
            if getattr(self, field):
                raise InvalidAuditRequest(message)
        if self.graph_policy_sha256 is not None:
            if self.graph_policy is None:
                raise InvalidAuditRequest("--graph-policy-sha256 requires --graph-policy")
            if not valid_policy_pin(self.graph_policy_sha256):
                raise InvalidAuditRequest("Expected a lowercase SHA-256 graph policy pin")


def valid_policy_pin(value: object) -> bool:
    """An exact SHA-256 pin supplied by a trusted caller."""
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


# Options a mode does not support, checked in order; add a row for a new option.
DIRECTORY_MODE_CONSTRAINTS: tuple[tuple[str, str], ...] = (
    ("git_trust_owner", "--git-trust-owner requires --git-base"),
    ("allow_no_python_changes", "--allow-no-python-changes requires --git-base"),
)
GIT_MODE_CONSTRAINTS: tuple[tuple[str, str], ...] = (
    ("graph_policy", "--graph-policy requires directory mode"),
    ("graph_policy_sha256", "--graph-policy-sha256 requires directory mode"),
    ("dependency_lock", "--dependency-lock requires directory mode"),
    ("engines", "--engine currently requires directory mode"),
    ("require_tests", "--require-tests requires a directory-wide scan; incompatible with --git-base"),
)


@dataclass(frozen=True)
class DirectoryAuditRequest:
    """What a directory audit needs: only directory-mode options."""
    root: Path
    severity: Severity = Severity.HIGH
    require_tests: bool = False
    design_checks: bool = False
    engines: tuple[str, ...] = ()
    graph_policy: Path | None = None
    graph_policy_sha256: str | None = None


@dataclass(frozen=True)
class GitAuditRequest:
    """What a Git diff audit needs: only Git-mode options."""
    root: Path
    base: str
    severity: Severity = Severity.HIGH
    design_checks: bool = False
    trust_owner: bool = False
    allow_no_python_changes: bool = False


def directory_request(request: AuditRequest) -> DirectoryAuditRequest:
    """The directory-mode part of a validated request."""
    return DirectoryAuditRequest(request.root, request.severity, request.require_tests,
                                 request.design_checks, request.engines, request.graph_policy,
                                 request.graph_policy_sha256)


def git_request(request: AuditRequest) -> GitAuditRequest:
    """The Git-mode part of a validated request; ``git_base`` must be set."""
    if request.git_base is None:
        raise InvalidAuditRequest("Git mode requires --git-base")
    return GitAuditRequest(request.root, request.git_base, request.severity,
                           request.design_checks, request.git_trust_owner,
                           request.allow_no_python_changes)


class DirectoryAudit(Protocol):
    """Audits a directory tree."""
    def run(self, request: DirectoryAuditRequest) -> Report:
        """Return a report; failures become report errors, never exceptions."""
        ...


class GitAudit(Protocol):
    """Audits the Python files changed between two commits."""
    def run(self, request: GitAuditRequest) -> Report:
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
        if request.git_base is not None:
            report = self.git.run(git_request(request))
        else:
            report = self.directory.run(directory_request(request))
        if request.graph_policy_sha256 is not None and not _pin_confirmed(request, report):
            return _unverified_policy_report(request, report)
        if request.dependency_lock is not None:
            report = self.dependencies.run(report, request.root, request.dependency_lock)
        return report


def _pin_confirmed(request: AuditRequest, report: Report) -> bool:
    """Require the expected digest and an affirmative verification flag."""
    return (report.graph_policy_pin_verified is True and
            report.graph_policy_sha256 == request.graph_policy_sha256)


def _unverified_policy_report(request: AuditRequest, report: Report) -> Report:
    """Do not read dependency data or contact an advisory service after pin failure."""
    statuses = dict(report.engine_status)
    statuses["module-graph"] = "incomplete"
    if request.dependency_lock is not None:
        statuses["pip-audit"] = "incomplete"
    return replace(report, errors=report.errors or ("Trusted graph policy pin not verified.",),
                   engine_status=tuple(statuses.items()),
                   graph_policy_sha256=None, graph_policy_pin_verified=False)
