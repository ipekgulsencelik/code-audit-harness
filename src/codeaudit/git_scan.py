"""Compatibility entry points for committed snapshot auditing."""
from functools import partial
from pathlib import Path
from typing import Callable

from .application.git_audit import audit_git
from .domain.models import Report, Severity
from .domain.ports import GitAuditError, GitSnapshotReader
from .infrastructure.git_reader import GitReader

__all__ = ["GitAuditError", "GitReader", "scan_git"]


def scan_git(root: Path, base_ref: str, fail_on: Severity = Severity.HIGH,
             design_checks: bool = False, *,
             reader_factory: Callable[[Path], GitSnapshotReader] | None = None,
             trust_owner: bool = False, allow_no_python_changes: bool = False) -> Report:
    if reader_factory is None:
        reader_factory = partial(GitReader, trust_owner=trust_owner)
    return audit_git(root, base_ref, fail_on, design_checks, reader_factory,
                     allow_no_python_changes)
