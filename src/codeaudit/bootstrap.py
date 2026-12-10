"""Composition root for the default audit service."""
from .application.audit import AuditService
from .infrastructure.audit_adapters import LocalDirectoryAudit, LocalGitAudit, PinnedDependencyAudit
from .infrastructure.tool_registry import default_registry


def default_audit_service() -> AuditService:
    registry = default_registry()
    return AuditService(LocalDirectoryAudit(registry), LocalGitAudit(),
                        PinnedDependencyAudit(), registry.names)
