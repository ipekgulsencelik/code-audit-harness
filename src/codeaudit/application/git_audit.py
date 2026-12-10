"""Compare committed snapshots through a narrow reader contract."""
import io
from pathlib import Path
import tokenize
from typing import Callable

from ..domain.models import Report, Severity
from ..domain.ports import GitAuditError, GitSnapshotReader
from ..domain.ast_rules import RuleStrategy, analyze_ast, default_strategies
from ..domain.limits import MAX_BYTES


def analyze(source: str, path: str, design_checks: bool):
    return analyze_ast(source, path, default_strategies(design_checks))


def audit_git(root: Path, base_ref: str, fail_on: Severity, design_checks: bool,
              reader_factory: Callable[[Path], GitSnapshotReader],
              allow_no_python_changes: bool = False, *,
              strategies: tuple[RuleStrategy, ...] | None = None) -> Report:
    if strategies is None:
        strategies = default_strategies(design_checks)
    findings = []
    errors = []
    scanned = 0
    changed: list[str] | None = None
    base = head = None
    try:
        reader = reader_factory(root)
        base = reader.commit(base_ref)
        head = reader.commit("HEAD")
        before, after = reader.tree(base), reader.tree(head)
        changed = sorted(name for name in after if before.get(name) != after[name])
        for name in changed:
            mode, kind, oid = after[name]
            try:
                if mode not in {"100644", "100755"} or kind != "blob":
                    raise GitAuditError("Non-regular Python blob.")
                size = reader.blob_size(oid)
                if size < 0 or size > MAX_BYTES:
                    raise GitAuditError("Python blob exceeds size limit.")
                data = reader.blob(oid)
                if len(data) != size:
                    raise GitAuditError("Unexpected blob size.")
                encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
                findings.extend(analyze_ast(data.decode(encoding), name, strategies))
                scanned += 1
            except (GitAuditError, UnicodeError, LookupError, SyntaxError, ValueError, RecursionError) as exc:
                errors.append(f"{name}: unable to audit committed blob ({type(exc).__name__}).")
    except (GitAuditError, UnicodeError, ValueError, OSError) as exc:
        errors.append(str(exc) if isinstance(exc, GitAuditError) else "Cannot read Git snapshot.")
    # Opt-in: a diff that verifiably touches no Python blob may pass. Any read
    # failure (changed is None) or unanalyzable blob still yields INCOMPLETE.
    if scanned == 0 and not (allow_no_python_changes and changed == [] and not errors):
        errors.append("No added or modified Python blobs were analyzed.")
    findings.sort(key=lambda f: (-int(f.severity), f.path, f.line, f.rule))
    return Report(tuple(findings), tuple(sorted(errors)), scanned, fail_on,
                  scope="git-diff", base_commit=base, head_commit=head)
