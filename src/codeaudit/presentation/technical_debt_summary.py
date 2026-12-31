"""Observed design-review changes between comparable directory audits."""
from collections import Counter
from typing import Iterator

from ..domain.history import History
from ..domain.models import Report
from ..domain.review_categories import REVIEW_CATEGORIES


def _count(counts: Counter[str], rules: tuple[str, ...]) -> int:
    return sum(counts[rule] for rule in rules)


def _comparable(report: Report, history: History | None) -> bool:
    return (history is not None and not history.reason and not report.errors
            and report.scope == "directory" and len(history.recent) >= 2
            and history.recent[0].complete and history.recent[1].complete)


def _comparison_counts(history: History | None, comparable: bool) -> tuple[Counter[str], Counter[str]]:
    """Collect observed changes only from comparable complete runs."""
    added: Counter[str] = Counter()
    absent: Counter[str] = Counter()
    if comparable and history is not None:
        added.update(item[0] for item in history.added)
        absent.update(item[0] for item in history.absent)
    return added, absent


def _category_rows(current: Counter[str], added: Counter[str], absent: Counter[str],
                   comparable: bool) -> Iterator[str]:
    """Render each category with counts or explicit unavailable-change cells."""
    for label, rules in REVIEW_CATEGORIES:
        total = _count(current, rules)
        yield f'<tr><th scope="row">{label}</th><td>{total}</td>'
        if comparable:
            new = _count(added, rules)
            values = (new, total - new, _count(absent, rules))
            yield from (f'<td>{value}</td>' for value in values)
        else:
            yield '<td>N/A</td><td>N/A</td><td>N/A</td>'
        yield '</tr>'


def render_technical_debt_summary(report: Report, history: History | None) -> str:
    """Count current signals and comparable location changes; no cost estimates."""
    current = Counter(item.rule for item in report.findings)
    comparable = _comparable(report, history)
    added, absent = _comparison_counts(history, comparable)
    parts = [
        '<section id="technical-debt-summary"><h2>Technical debt review signals</h2>',
        '<p>Observed design and architecture occurrences, not remediation hours, '
        'monetary debt or confirmed defects. Zero does not establish that a '
        'check ran or passed. Changes use rule, severity, file and line; '
        'a moved location can appear new and no longer observed.</p>',
    ]
    if report.errors:
        parts.append('<p><strong>Partial evidence:</strong> current counts may be incomplete.</p>')
    if not comparable:
        parts.append('<p>Change comparison unavailable; N/A is not zero. '
                     'Two comparable complete directory runs are required.</p>')
    parts.append('<div class="solid-scroll"><table class="solid-table"><thead><tr>'
                 '<th scope="col">Category</th><th scope="col">Current</th>'
                 '<th scope="col">New</th><th scope="col">Unchanged</th>'
                 '<th scope="col">No longer observed</th></tr></thead><tbody>')
    parts.extend(_category_rows(current, added, absent, comparable))
    parts.append('</tbody></table></div><p>No longer observed does not '
                 'confirm remediation. Filters leave these full-report counts unchanged.</p></section>')
    return "".join(parts)
