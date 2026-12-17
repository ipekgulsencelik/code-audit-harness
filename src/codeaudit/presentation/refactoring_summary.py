"""Prioritize observed architectural and design findings, not estimated effort."""
from collections import Counter
from dataclasses import dataclass

from ..domain.models import Report, Severity
from .html_text import visible_text

_REVIEW_RULES = frozenset({
    "ARC001", "ARC002", "ARC003", "DES001", "DES002", "DES003", "DEBT001",
    "SOL001", "SOL002", "SOL003", "SOL004", "SOL005", "SOL006", "SOL007",
    "SOL008", "SOL009", "SOL010",
})
_LEVELS = tuple(reversed(tuple(Severity)))
_MAX_FILES = 10


@dataclass(frozen=True)
class FilePriority:
    path: str
    counts: tuple[int, ...]
    rules: tuple[str, ...]


def refactoring_priorities(report: Report) -> tuple[FilePriority, ...]:
    """Group exact review-rule occurrences; sort severity counts then raw path."""
    counts: dict[str, Counter[Severity]] = {}
    rules: dict[str, set[str]] = {}
    for item in report.findings:
        if item.rule in _REVIEW_RULES:
            counts.setdefault(item.path, Counter())[item.severity] += 1
            rules.setdefault(item.path, set()).add(item.rule)
    rows = [FilePriority(path, tuple(levels[level] for level in _LEVELS),
                         tuple(sorted(rules[path]))) for path, levels in counts.items()]
    return tuple(sorted(rows, key=lambda row: (tuple(-n for n in row.counts), row.path)))


def render_refactoring_summary(report: Report) -> str:
    """Show a bounded list of observed review priorities without changing the gate."""
    rows = refactoring_priorities(report)
    parts = [
        '<section id="refactoring-summary"><h2>Refactoring review priorities</h2>',
        '<p>Observed architecture, design, technical-debt and SOLID findings only. '
        'Ranked by critical, high, medium and low occurrence counts, in that order; '
        'ties use file path. Not an effort estimate or a remediation plan. '
        'Security and other findings remain in the full report.</p>',
    ]
    if report.errors:
        parts.append('<p><strong>Partial evidence:</strong> the ranking may omit '
                     'unverified files or checks.</p>')
    if not rows:
        parts.append('<p>No matching findings observed; this does not establish '
                     'that review checks ran or passed.</p></section>')
        return "".join(parts)
    parts.append(f'<p>Showing {min(len(rows), _MAX_FILES)} of {len(rows)} files with '
                 'matching findings. Full findings and fixes remain below.</p>')
    parts.append('<div class="solid-scroll"><table class="solid-table"><thead><tr>'
                 '<th scope="col">File</th>')
    parts.extend(f'<th scope="col">{level.name.title()}</th>' for level in _LEVELS)
    parts.append('<th scope="col">Total</th><th scope="col">Rules</th></tr></thead><tbody>')
    for row in rows[:_MAX_FILES]:
        parts.append(f'<tr><th scope="row"><code>{visible_text(row.path)}</code></th>')
        parts.extend(f'<td>{n}</td>' for n in row.counts)
        parts.append(f'<td><strong>{sum(row.counts)}</strong></td>'
                     f'<td>{", ".join(row.rules)}</td></tr>')
    parts.append('</tbody></table></div></section>')
    return "".join(parts)
