"""Composition root: assemble the CLI audit service from trusted factories."""
from .application.audit import AuditService
from .composition.auxiliary import default_dependency_audit, default_git_audit
from .composition.directory import default_directory_audit
from .composition.engines import default_registry as default_registry
from .domain.ports import ProcessRunner
from .infrastructure.process import LocalProcessRunner

ADVISORY_TIMEOUT = 120


def default_advisory_runner() -> ProcessRunner:
    """Process runner for pip-audit lookups, with the advisory timeout."""
    return LocalProcessRunner(timeout=ADVISORY_TIMEOUT)


def default_audit_service() -> AuditService:
    """The fully wired AuditService used by the CLI."""
    registry = default_registry()
    return AuditService(
        default_directory_audit(registry),
        default_git_audit(),
        default_dependency_audit(default_advisory_runner()),
        registry.names,
    )
