"""Compatibility entry point for directory scanning."""
from pathlib import Path

from .application.source_audit import audit_sources
from .domain.limits import MAX_BYTES
from .domain.models import Report, Severity
from .domain.ports import SourceProvider
from .infrastructure.source_provider import FilesystemSourceProvider, SKIP

__all__ = ["MAX_BYTES", "SKIP", "scan"]


def scan(root: Path, fail_on: Severity = Severity.HIGH, require_tests: bool = False,
         design_checks: bool = False, *, provider: SourceProvider | None = None) -> Report:
    return audit_sources(FilesystemSourceProvider(root) if provider is None else provider,
                         fail_on, require_tests, design_checks)
