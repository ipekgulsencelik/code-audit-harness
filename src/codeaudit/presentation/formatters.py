"""Report rendering, independent of audit orchestration."""
import json
from types import MappingProxyType
from typing import Callable, Mapping

from ..domain.models import Report
from .sarif import to_sarif

Formatter = Callable[[Report], str]


def render_text(report: Report) -> str:
    """Human-readable report; paths and errors are ASCII-escaped."""
    lines = []
    for finding in report.findings:
        lines.append(f"{finding.severity.name:8} {finding.rule} {ascii(finding.path)}:{finding.line} {finding.message}")
        lines.append(f"         Fix: {finding.remediation}")
    for error in report.errors:
        lines.append(f"ERROR: {ascii(error)}")
    if report.graph_policy_sha256 is not None:
        state = "pin matched" if report.graph_policy_pin_verified else "unpinned"
        lines.append(f"Graph policy SHA-256: {ascii(report.graph_policy_sha256)} ({state})")
    lines.append(f"{report.to_dict()['status'].upper()} | files={report.files_scanned} | risk={report.risk_score}/100 | findings={len(report.findings)}")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    """The JSON report, ASCII-only."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=True)


def render_sarif(report: Report) -> str:
    """The SARIF 2.1.0 report, ASCII-only."""
    return json.dumps(to_sarif(report), indent=2, ensure_ascii=True)


# Register new output formats here; the CLI offers exactly these names.
FORMATTERS: Mapping[str, Formatter] = MappingProxyType({
    "text": render_text, "json": render_json, "sarif": render_sarif,
})


def render_report(report: Report, format_name: str) -> str:
    """Render ``report`` with the formatter registered as ``format_name``."""
    try:
        formatter = FORMATTERS[format_name]
    except KeyError:
        raise ValueError("Unknown report format.") from None
    return formatter(report)
