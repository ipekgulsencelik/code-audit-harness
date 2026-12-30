"""Render a self-contained audit with optional local history controls."""
from collections import Counter

from ..domain.history import History, Run
from ..domain.models import Finding, Report, Severity
from . import dashboard_controls as controls
from .mutation_summary import MutationSummary, render_mutations
from .solid_summary import render_solid_summary
from .refactoring_summary import render_refactoring_summary
from .technical_debt_summary import render_technical_debt_summary
from .html_text import visible_text as _text

_STYLE = """
*{box-sizing:border-box}
body{max-width:1040px;margin:auto;padding:3vw;background:#f3f6fa;color:#183047;
font:16px/1.5 system-ui,sans-serif;overflow-wrap:anywhere}
header,section,article{padding:1.2rem;border-radius:14px;background:white;margin:1rem 0}
header{color:white;background:#123252;border-top:6px solid #41cfaa}
header.fail{border-color:#ff9a82}header.incomplete{border-color:#facc67}
h1,h2,h3,p{margin:.4rem 0}h2{font-size:1.2rem}h3{font-size:1rem}
small{letter-spacing:.08em}code{white-space:pre-wrap}
.row{display:grid;grid-template-columns:6rem 1fr 3rem;gap:.6rem;align-items:center}
meter{width:100%;height:1.6rem;accent-color:#087870}
.solid-scroll{overflow-x:auto}.solid-table{width:100%;border-collapse:collapse;
font-variant-numeric:tabular-nums}.solid-table th,.solid-table td{padding:.55rem;
border-bottom:1px solid #dbe4ec;text-align:right}.solid-table th:first-child{text-align:left}
@media print{.solid-scroll{overflow:visible}.solid-table th,.solid-table td{padding:.25rem}}
article{border-left:5px solid #7286a1}article.high,article.critical{border-color:#b73c30}
article.medium{border-color:#ac6900}aside{color:#80260c;background:#fff0e8;padding:1rem}
@media print{body{background:white;padding:0}article{break-inside:avoid}header{color:black}}
"""


def _finding(item: Finding) -> str:
    level = item.severity.name
    return (
        f'<article class="{level.lower()}"><h3>{level} · {_text(item.rule)}</h3>'
        f'<code>{_text(item.path)}:{item.line}</code>'
        f'<p>{_text(item.message)}</p><p><strong>Fix</strong> {_text(item.remediation)}</p></article>'
    )


def _bar(value: float | None, maximum: float, label: str) -> str:
    if value is None:
        return '<span class="missing">N/A</span>'
    width = 100 * value / maximum if maximum else 0
    return (f'<span class="metric"><span class="track" aria-hidden="true">'
            f'<i style="width:{width:.4f}%"></i></span><b>{label}</b></span>')


def _trend_row(run: Run, peak: int, density: float) -> str:
    day = _text(run.utc[:10])
    total = run.total if run.complete else None
    rate = run.total / run.files if run.complete and run.files > 0 else None
    return (f'<tr data-day="{day}"><th scope="row">#{run.number} · {day}</th>'
            f'<td>{_bar(total, peak, str(total))}</td>'
            f'<td>{_bar(rate, density, format(rate, ".2f") if rate is not None else "")}</td></tr>')


def _trends(history: History) -> str:
    """Keep each zero-based scale stable when dates are filtered."""
    totals = [r.total for r in history.recent if r.complete]
    rates = [r.total / r.files for r in history.recent if r.complete and r.files > 0]
    peak = max(totals, default=0)
    density = max(rates, default=0.0)
    parts = [
        '<h3>Finding trends · oldest first</h3>',
        '<p>Each column starts at zero and uses its own peak across all displayed runs. '
        'N/A marks incomplete evidence or a missing denominator.</p>',
        '<table id="trends"><thead><tr><th scope="col">Run · UTC</th>'
        '<th scope="col">Findings</th><th scope="col">Findings per file</th>'
        '</tr></thead><tbody>',
    ]
    for run in reversed(history.recent):
        parts.append(_trend_row(run, peak, density))
    return "".join(parts) + "</tbody></table>"


def _timeline(history: History) -> str:
    parts = ['<section><h2>Audit dashboard</h2>']
    if history.reason:
        parts.append(f'<p>{_text(history.reason)}</p>')
    else:
        parts.append(f'<p><strong>{len(history.added)} new</strong> · '
                     f'{history.retained} unchanged · {len(history.absent)} no longer observed</p>')
        parts.append('<p>Matching uses rule, severity, file and line. Moving code can '
                     'change the result. Disappearance does not confirm a fix.</p>')
        for title, items in (("New locations", history.added),
                             ("No longer observed", history.absent)):
            if items:
                parts.append(f'<details><summary>{title} ({len(items)})</summary><ul>')
                parts.extend(f'<li>{_text(rule)} · {_text(level)} · '
                             f'<code>{_text(path)}:{line}</code></li>'
                             for rule, level, path, line in items)
                parts.append('</ul></details>')
    parts.append(controls.DATES)
    parts.append(_trends(history))
    parts.append('<h3>Recent runs · UTC · newest first</h3>')
    maximum = max([1] + [run.total for run in history.recent if run.complete])
    for run in history.recent:
        parts.append(f'<div class="run" data-day="{_text(run.utc[:10])}">')
        parts.append(f'<p>#{run.number} · {_text(run.utc)} · <b>{_text(run.verdict)}</b> · '
                     f'{run.files} files · {run.total} findings</p>')
        if run.complete:
            parts.append(f'<meter aria-label="Findings in run {run.number}" '
                         f'max="{maximum}" value="{run.total}"></meter>')
        else:
            parts.append('<strong>Partial evidence</strong>')
        parts.append('</div>')
    return "".join(parts) + "</section>"


def _report_header(report: Report, history: History | None) -> list[str]:
    status = ("PASS", "FAIL", "INCOMPLETE")[report.exit_code]
    total = len(report.findings)
    policy = f"script-src 'sha256-{controls.SCRIPT_HASH}'; " if history is not None else ""
    style = _STYLE + (controls.STYLE if history is not None else "")
    return [
        '<!doctype html><html lang="en"><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; """
        f"""{policy}style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">""",
        f'<title>CodeAudit · {status}</title><style>{style}</style><body>',
        f'<header class="{status.lower()}"><small>CODEAUDIT / {_text(report.scope)}</small>',
        f'<h1>{status}</h1><p>{report.files_scanned} files scanned · {total} findings · '
        f'{len(report.errors)} errors</p><p>Fail threshold {report.fail_on.name} · '
        f'Triage score {report.risk_score}/100</p></header>',
    ]


def _evidence_sections(report: Report) -> list[str]:
    parts: list[str] = []
    if report.graph_policy_sha256 is not None:
        pin_state = "Pin matched" if report.graph_policy_pin_verified else "Unpinned"
        parts.append('<section><h2>Architecture policy evidence</h2>'
                     f'<p>{pin_state} · SHA-256: <code>{_text(report.graph_policy_sha256)}</code></p></section>')
    if report.errors:
        parts.append('<aside><h2>Incomplete evidence</h2>')
        parts.extend(f'<p>{_text(error)}</p>' for error in report.errors)
        parts.append('</aside>')
    return parts


def _audit_context(report: Report) -> list[str]:
    parts: list[str] = []
    if report.engine_status or report.base_commit or report.head_commit:
        parts.append('<section><h2>Audit context</h2>')
        for label, value in (("Base", report.base_commit), ("Head", report.head_commit)):
            if value:
                parts.append(f'<p>{label} <code>{_text(value)}</code></p>')
        parts.extend(f'<p>{_text(k)} · {_text(v)}</p>' for k, v in report.engine_status)
        parts.append('</section>')
    return parts


def render_html(report: Report, *, history: History | None = None,
                mutations: MutationSummary | None = None) -> str:
    """Use the domain verdict even when blocking findings coexist with errors."""
    parts = _report_header(report, history)
    if mutations is not None:
        parts.append(render_mutations(mutations))
    if history is not None:
        parts.append(_timeline(history))
    parts.extend(_evidence_sections(report))
    total = len(report.findings)
    counts = Counter(f.severity for f in report.findings)
    parts.append('<section><h2>Findings by severity</h2>')
    for level in reversed(tuple(Severity)):
        count = counts[level]
        parts.append(
            f'<div class="row">{level.name}<meter aria-label="{level.name}" '
            f'max="{max(1, total)}" value="{count}"></meter><b>{count}</b></div>'
        )
    parts.append('</section>')
    parts.append(render_solid_summary(report))
    parts.append(render_refactoring_summary(report))
    parts.append(render_technical_debt_summary(report, history))
    parts.extend(_audit_context(report))
    if history is not None:
        parts.extend((controls.FILTERS, '<div id="finding-list">'))
    parts.extend(_finding(item) for item in report.findings)
    if history is not None:
        parts.append(f'</div><script>{controls.SCRIPT}</script>')
    parts.append('</body></html>')
    return "".join(parts)
