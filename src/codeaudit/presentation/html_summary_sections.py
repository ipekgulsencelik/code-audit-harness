"""Full-report finding summaries, independent of page layout and controls."""
from collections import Counter

from ..domain.history import History
from ..domain.models import Report, Severity
from .refactoring_summary import render_refactoring_summary
from .solid_summary import render_solid_summary
from .technical_debt_summary import render_technical_debt_summary


def _severity_section(report: Report) -> str:
    """Render severity counts using the same full-report meter scale."""
    total = len(report.findings)
    counts = Counter(f.severity for f in report.findings)
    parts = ['<section><h2>Findings by severity</h2>']
    for level in reversed(tuple(Severity)):
        count = counts[level]
        parts.append(
            f'<div class="row">{level.name}<meter aria-label="{level.name}" '
            f'max="{max(1, total)}" value="{count}"></meter><b>{count}</b></div>'
        )
    parts.append('</section>')
    return "".join(parts)


def render_summary_sections(report: Report, history: History | None) -> str:
    """Render severity and design review summaries in document order."""
    return "".join((
        _severity_section(report),
        render_solid_summary(report),
        render_refactoring_summary(report),
        render_technical_debt_summary(report, history),
    ))
