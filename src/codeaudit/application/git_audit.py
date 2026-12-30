"""Compare committed snapshots through a narrow reader contract."""
from pathlib import Path
from typing import Callable

from ..domain.models import Finding, Report, Severity, ordered
from ..domain.ports import GitAuditError, GitSnapshotReader
from ..domain.ast_rules import RuleStrategy, analyze_ast, default_strategies
from ..domain.limits import MAX_BYTES
from .source_audit import ANALYSIS_ERRORS, analyze_bytes

REGULAR_MODES = frozenset({"100644", "100755"})


def analyze(source: str, path: str, design_checks: bool):
    """Analyze one source string with the default rules (compatibility helper)."""
    return analyze_ast(source, path, default_strategies(design_checks))


def changed_files(reader: GitSnapshotReader, base: str, head: str) -> tuple[list[str], dict, bool]:
    """Added/modified Python paths, head entries, and whether Python was deleted."""
    before, after = reader.tree(base), reader.tree(head)
    return sorted(name for name in after if before.get(name) != after[name]), after, bool(before.keys() - after.keys())


def read_blob(reader: GitSnapshotReader, entry: tuple[str, str, str]) -> bytes:
    """Read one regular, size-bounded committed blob; raise GitAuditError otherwise."""
    mode, kind, oid = entry
    if mode not in REGULAR_MODES or kind != "blob":
        raise GitAuditError("Non-regular Python blob.")
    size = reader.blob_size(oid)
    if size < 0 or size > MAX_BYTES:
        raise GitAuditError("Python blob exceeds size limit.")
    data = reader.blob(oid)
    if len(data) != size:
        raise GitAuditError("Unexpected blob size.")
    return data


def _verified_no_python_changes(changed: list[str] | None, deleted: bool, errors: list[str]) -> bool:
    """An unreadable diff leaves changed as None, distinct from a verified empty list."""
    return changed == [] and not deleted and not errors


def audit_git(root: Path, base_ref: str, fail_on: Severity, design_checks: bool,
              reader_factory: Callable[[Path], GitSnapshotReader],
              allow_no_python_changes: bool = False, *,
              strategies: tuple[RuleStrategy, ...] | None = None) -> Report:
    """Audit Python blobs added or modified between ``base_ref`` and ``HEAD``.

    The working tree is ignored. A diff with no analyzed blob is incomplete
    unless ``allow_no_python_changes`` is set and the diff verifiably has no
    Python change.
    """
    if strategies is None:
        strategies = default_strategies(design_checks)
    findings: list[Finding] = []
    errors: list[str] = []
    scanned = 0
    changed: list[str] | None = None
    deleted = False
    base = head = None
    try:
        reader = reader_factory(root)
        base = reader.commit(base_ref)
        head = reader.commit("HEAD")
        changed, after, deleted = changed_files(reader, base, head)
        for name in changed:
            try:
                findings.extend(analyze_bytes(read_blob(reader, after[name]), name, strategies))
                scanned += 1
            except (GitAuditError, *ANALYSIS_ERRORS) as exc:
                errors.append(f"{name}: unable to audit committed blob ({type(exc).__name__}).")
    except (GitAuditError, UnicodeError, ValueError, OSError) as exc:
        errors.append(str(exc) if isinstance(exc, GitAuditError) else "Cannot read Git snapshot.")
    if scanned == 0 and not (allow_no_python_changes and _verified_no_python_changes(changed, deleted, errors)):
        errors.append("No added or modified Python blobs were analyzed.")
    return Report(ordered(findings), tuple(sorted(errors)), scanned, fail_on,
                  scope="git-diff", base_commit=base, head_commit=head)
