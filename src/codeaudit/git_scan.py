"""Compatibility entry points for committed snapshot auditing."""
from pathlib import Path
from typing import Callable

from .application.git_audit import audit_git
from .domain.models import Report, Severity
from .domain.ports import GitAuditError, GitSnapshotReader
from .infrastructure.git_reader import GitReader

__all__ = ["GitAuditError", "GitReader", "scan_git"]


def scan_git(root: Path, base_ref: str, fail_on: Severity = Severity.HIGH,
             design_checks: bool = False, *,
             reader_factory: Callable[[Path], GitSnapshotReader] | None = None) -> Report:
    return audit_git(root, base_ref, fail_on, design_checks,
                     GitReader if reader_factory is None else reader_factory)
