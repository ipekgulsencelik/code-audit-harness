"""SARIF 2.1.0 serialization for static audit evidence."""
from urllib.parse import quote

from ..domain.models import Report, Severity
from ..domain.rule_catalog import RULES


def to_sarif(report: Report) -> dict:
    """SARIF 2.1.0 document with rules, results, invocation status and run properties."""
    levels = {Severity.LOW: "note", Severity.MEDIUM: "warning",
              Severity.HIGH: "error", Severity.CRITICAL: "error"}
    rules = [{"id": rule.code, "shortDescription": {"text": rule.message},
              "help": {"text": rule.remediation},
              "defaultConfiguration": {"level": levels[rule.severity]}}
             for rule in sorted(RULES.values(), key=lambda r: r.code)]
    known = {rule['id'] for rule in rules}
    for finding in report.findings:
        if finding.rule not in known:
            rules.append({'id': finding.rule, 'shortDescription': {'text': finding.message},
                          'help': {'text': finding.remediation}})
            known.add(finding.rule)
    default_help = {rule.code: rule.remediation for rule in RULES.values()}
    results = []
    for finding in report.findings:
        result: dict[str, object] = {"ruleId": finding.rule, "level": levels[finding.severity],
                  "message": {"text": finding.message},
                  "properties": {"severity": finding.severity.name.lower()}}
        if default_help.get(finding.rule, finding.remediation) != finding.remediation:
            result["properties"] = {"severity": finding.severity.name.lower(),
                                    "remediation": finding.remediation}
        if finding.path != ".":
            result["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": quote(finding.path, safe="/")},
                "region": {"startLine": finding.line}}}]
        results.append(result)
    invocation = {"executionSuccessful": not report.errors,
                  "exitCode": report.exit_code,
                  "toolExecutionNotifications": [
                      {"level": "error", "message": {"text": error}}
                      for error in report.errors]}
    properties: dict[str, object] = {"scope": report.scope, "riskScore": report.risk_score,
                  "engineStatus": dict(report.engine_status), "filesScanned": report.files_scanned, "status": report.to_dict()["status"]}
    if report.base_commit:
        properties["baseCommit"] = report.base_commit
    if report.head_commit:
        properties["headCommit"] = report.head_commit
    if report.graph_policy_sha256 is not None:
        properties["graphPolicySha256"] = report.graph_policy_sha256
        properties["graphPolicyPinVerified"] = report.graph_policy_pin_verified
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "CodeAudit Harness", "rules": rules}},
                      "invocations": [invocation], "results": results,
                      "properties": properties}]}
