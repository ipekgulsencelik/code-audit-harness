"""Read-only PR annotations for added Python lines in a GitHub merge snapshot."""
from bisect import bisect_right
from dataclasses import dataclass
import os
from pathlib import Path
import re
import sys

from codeaudit.application.git_audit import audit_git
from codeaudit.application.source_audit import safe_python_path
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.ports import GitAuditError
from codeaudit.infrastructure.git_reader import GitReader

MAX_ANNOTATIONS = 10
_HUNK = re.compile(rb"^@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,([0-9]+))? @@", re.MULTILINE)


@dataclass(frozen=True)
class Review:
    findings: tuple[Finding, ...]
    scanned: int
    incomplete: bool


def added_ranges(patch: bytes) -> list[range]:
    """Git zero-context hunk coordinates. Deletion-only hunks have count zero."""
    spans = []
    for match in _HUNK.finditer(patch):
        start = int(match[1])
        count = int(match[2] or b"1")
        if count:
            spans.append(range(start, start + count))
    return spans


def review(root: Path, base: str, head: str) -> Review:
    """Audit committed blobs, never working files. Use the merge's exact first parent."""
    reader = GitReader(root)
    if reader.commit("HEAD") != head or reader.commit("HEAD^1") != base:
        raise GitAuditError("Snapshot mismatch")
    before, after = reader.tree(base), reader.tree(head)
    # Deletions have no right-side lines. Keep any actual read failures visible.
    if not any(before.get(path) != item for path, item in after.items()):
        return Review((), 0, False)
    report = audit_git(root, base, Severity.HIGH, True, lambda _: reader, True)
    if report.head_commit != head or report.base_commit != base:
        raise GitAuditError("Audit snapshot mismatch")
    return _select(reader, report, before, after)


def _select(reader: GitReader, report: Report, before: dict, after: dict) -> Review:
    """Keep the first finding for each right-side location and rule."""
    spans: dict[str, list[range]] = {}
    seen: set[tuple[str, int, str]] = set()
    selected: list[Finding] = []
    for item in report.findings:
        path = item.path
        key = (path, item.line, item.rule)
        if key in seen:
            continue
        seen.add(key)
        if path in before and before[path][0] in {"100644", "100755"}:
            if path not in spans:
                patch = reader.run("diff", "--no-ext-diff", "--no-textconv", "--no-color",
                                   "--text", "--unified=0", before[path][2], after[path][2])
                spans[path] = added_ranges(patch)
            ranges = spans[path]
            pos = bisect_right(ranges, item.line, key=lambda span: span.start) - 1
            if pos < 0 or item.line not in ranges[pos]:
                continue
        selected.append(item)
    return Review(tuple(selected), report.files_scanned, bool(report.errors))


def _escape(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def annotation(item: Finding) -> str:
    """Escape Actions command data and metadata separately."""
    if (not safe_python_path(item.path) or not item.path.isprintable()
            or "\\" in item.path or "##[" in item.path):
        raise ValueError("Unrepresentable annotation path")
    path = _escape(item.path).replace(",", "%2C").replace(":", "%3A")
    level = "warning" if item.severity >= Severity.MEDIUM else "notice"
    text = f"{item.rule} ({item.severity.name}) {item.message} Fix: {item.remediation}"
    return f"::{level} file={path},line={item.line}::{_escape(text)}"


def publish(result: Review) -> int:
    """Advisory findings. An incomplete analysis still fails this check."""
    emitted = 0
    incomplete = result.incomplete
    for item in result.findings:
        if emitted >= MAX_ANNOTATIONS:
            break
        try:
            print(annotation(item))
        except ValueError:
            incomplete = True
            continue
        emitted += 1
    status = "Incomplete" if incomplete else "Complete"
    summary = (f"### CodeAudit PR review · {status}\n\n"
               f"Python files scanned: {result.scanned} · Added-line findings: {len(result.findings)}"
               f" · Annotations emitted: {emitted}\n\n"
               "This review is advisory. Use the full audit for the quality gate.\n")
    if target := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(target).open("a", encoding="utf-8") as stream:
            stream.write(summary)
    else:
        print(summary)
    return 2 if incomplete else 0


def main() -> int:
    try:
        return publish(review(Path(os.environ["SNAPSHOT"]), os.environ["BASE_SHA"],
                              os.environ["MERGE_SHA"]))
    except (GitAuditError, OSError, ValueError, KeyError):
        print("::error::CodeAudit could not verify the PR snapshot or publish its review.")
        return 2


if __name__ == "__main__":
    sys.exit(main())
