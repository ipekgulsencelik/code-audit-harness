"""Report rendering, independent of audit orchestration."""
import json

from ..domain.models import Report
from ..sarif import to_sarif


def render_report(report: Report, format_name: str) -> str:
    if format_name == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=True)
    if format_name == "sarif":
        return json.dumps(to_sarif(report), indent=2, ensure_ascii=True)
    if format_name != "text":
        raise ValueError("Unknown report format.")
    lines = []
    for finding in report.findings:
        lines.append(f"{finding.severity.name:8} {finding.rule} {ascii(finding.path)}:{finding.line} {finding.message}")
        lines.append(f"         Fix: {finding.remediation}")
    for error in report.errors:
        lines.append(f"ERROR: {ascii(error)}")
    lines.append(f"{report.to_dict()['status'].upper()} | files={report.files_scanned} | risk={report.risk_score}/100 | findings={len(report.findings)}")
    return "\n".join(lines)
