"""Render one audit as a static, self-contained document."""
from collections import Counter
from html import escape

from ..domain.models import Finding, Report, Severity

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
article{border-left:5px solid #7286a1}article.high,article.critical{border-color:#b73c30}
article.medium{border-color:#ac6900}aside{color:#80260c;background:#fff0e8;padding:1rem}
@media print{body{background:white;padding:0}article{break-inside:avoid}header{color:black}}
"""


def _text(value: str) -> str:
    """Show control characters and unpaired surrogates as visible escapes."""
    return escape("".join(c if c.isprintable() else ascii(c)[1:-1] for c in value))


def _finding(item: Finding) -> str:
    level = item.severity.name
    return (
        f'<article class="{level.lower()}"><h3>{level} · {_text(item.rule)}</h3>'
        f'<code>{_text(item.path)}:{item.line}</code>'
        f'<p>{_text(item.message)}</p><p><strong>Fix</strong> {_text(item.remediation)}</p></article>'
    )


def render_html(report: Report) -> str:
    """Use the domain verdict even when blocking findings coexist with errors."""
    status = ("PASS", "FAIL", "INCOMPLETE")[report.exit_code]
    total = len(report.findings)
    counts = Counter(f.severity for f in report.findings)
    parts = [
        '<!doctype html><html lang="en"><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; """
        """style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">""",
        f'<title>CodeAudit · {status}</title><style>{_STYLE}</style><body>',
        f'<header class="{status.lower()}"><small>CODEAUDIT / {_text(report.scope)}</small>',
        f'<h1>{status}</h1><p>{report.files_scanned} files scanned · {total} findings · '
        f'{len(report.errors)} errors</p><p>Fail threshold {report.fail_on.name} · '
        f'Triage score {report.risk_score}/100</p></header>',
    ]
    if report.errors:
        parts.append('<aside><h2>Incomplete evidence</h2>')
        parts.extend(f'<p>{_text(error)}</p>' for error in report.errors)
        parts.append('</aside>')
    parts.append('<section><h2>Findings by severity</h2>')
    for level in reversed(tuple(Severity)):
        count = counts[level]
        parts.append(
            f'<div class="row">{level.name}<meter aria-label="{level.name}" '
            f'max="{max(1, total)}" value="{count}"></meter><b>{count}</b></div>'
        )
    parts.append('</section>')
    if report.engine_status or report.base_commit or report.head_commit:
        parts.append('<section><h2>Audit context</h2>')
        for label, value in (("Base", report.base_commit), ("Head", report.head_commit)):
            if value:
                parts.append(f'<p>{label} <code>{_text(value)}</code></p>')
        parts.extend(f'<p>{_text(k)} · {_text(v)}</p>' for k, v in report.engine_status)
        parts.append('</section>')
    parts.extend(_finding(item) for item in report.findings)
    parts.append('</body></html>')
    return "".join(parts)
