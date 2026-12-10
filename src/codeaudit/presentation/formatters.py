"""Report rendering, independent of audit orchestration."""
import json
from types import MappingProxyType
from typing import Callable, Mapping

from ..domain.models import Report
from .sarif import to_sarif

Formatter = Callable[[Report], str]


def render_text(report: Report) -> str:
    lines = []
    for finding in report.findings:
        lines.append(f"{finding.severity.name:8} {finding.rule} {ascii(finding.path)}:{finding.line} {finding.message}")
        lines.append(f"         Fix: {finding.remediation}")
    for error in report.errors:
        lines.append(f"ERROR: {ascii(error)}")
    lines.append(f"{report.to_dict()['status'].upper()} | files={report.files_scanned} | risk={report.risk_score}/100 | findings={len(report.findings)}")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=True)


def render_sarif(report: Report) -> str:
    return json.dumps(to_sarif(report), indent=2, ensure_ascii=True)


# Register new output formats here; the CLI offers exactly these names.
FORMATTERS: Mapping[str, Formatter] = MappingProxyType({
    "text": render_text, "json": render_json, "sarif": render_sarif,
})


def render_report(report: Report, format_name: str) -> str:
    try:
        formatter = FORMATTERS[format_name]
    except KeyError:
        raise ValueError("Unknown report format.") from None
    return formatter(report)
