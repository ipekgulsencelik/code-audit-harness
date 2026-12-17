"""Observed SOLID findings by principle; no compliance or coverage score."""
from collections import Counter

from ..domain.models import Report, Severity

# Exact rule IDs only. Architecture findings retain their separate identity.
_PRINCIPLES = (
    ("S", "Single Responsibility", ("SOL001",)),
    ("O", "Open/Closed", ("SOL009",)),
    ("L", "Liskov Substitution", ("SOL003", "SOL004", "SOL005", "SOL006", "SOL007", "SOL008")),
    ("I", "Interface Segregation", ("SOL002",)),
    ("D", "Dependency Inversion", ("SOL010",)),
)


def render_solid_summary(report: Report) -> str:
    """Render observed counts only, independent of filters and audit verdict."""
    counts = Counter((item.rule, item.severity) for item in report.findings)
    levels = tuple(reversed(tuple(Severity)))
    parts = [
        '<section id="solid-summary"><h2>SOLID findings by principle</h2>',
        '<p>Observed SOL001–SOL010 findings in this report. Counts are not a '
        'compliance score. Zero means none observed, not that a principle passed '
        'or was checked. Architecture rules are excluded.</p>',
    ]
    if report.errors:
        parts.append('<p><strong>Partial evidence:</strong> some inputs or checks '
                     'were incomplete.</p>')
    parts.append('<div class="solid-scroll"><table class="solid-table"><thead><tr>'
                 '<th scope="col">Principle</th>')
    parts.extend(f'<th scope="col">{level.name.title()}</th>' for level in levels)
    parts.append('<th scope="col">Total</th></tr></thead><tbody>')
    for letter, label, rules in _PRINCIPLES:
        values = [sum(counts[rule, level] for rule in rules) for level in levels]
        parts.append(f'<tr><th scope="row">{letter} · {label}</th>')
        parts.extend(f'<td>{value}</td>' for value in values)
        parts.append(f'<td><strong>{sum(values)}</strong></td></tr>')
    parts.append('</tbody></table></div></section>')
    return "".join(parts)
