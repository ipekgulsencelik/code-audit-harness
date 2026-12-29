"""Validate complete multi-engine self-audit evidence before adjudication.

Unlike check_self_audit.py, this initial inventory accepts a coherent FAIL
verdict, but never an incomplete run. It does not waive any finding.
"""
from collections import Counter
import json
from pathlib import Path
import sys


REQUIRED = frozenset({"builtin", "module-graph", "ruff", "bandit", "mypy"})
LEVELS = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}


def validate(document, exit_code: int) -> dict:
    if not isinstance(document, dict) or document.get("version") != "2.1.0":
        raise ValueError("Unexpected SARIF version.")
    runs = document["runs"]
    if not isinstance(runs, list) or len(runs) != 1:
        raise ValueError("Expected one audit run.")
    run = runs[0]
    props = run["properties"]
    if (props["scope"] != "python-snapshot" or type(props["filesScanned"]) is not int
            or props["filesScanned"] < 1):
        raise ValueError("Missing snapshot evidence.")
    statuses = props["engineStatus"]
    if (not isinstance(statuses, dict) or set(statuses) != REQUIRED
            or any(value != "completed" for value in statuses.values())):
        raise ValueError("Required engine evidence missing or incomplete.")
    invocations = run["invocations"]
    if (not isinstance(invocations, list) or len(invocations) != 1
            or invocations[0]["executionSuccessful"] is not True
            or invocations[0]["toolExecutionNotifications"] != []):
        raise ValueError("Incomplete invocation evidence.")
    results = run["results"]
    if not isinstance(results, list):
        raise ValueError("Invalid results.")
    counts: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    for result in results:
        severity = result["properties"]["severity"]
        rule = result["ruleId"]
        if (not isinstance(rule, str) or not rule or severity not in LEVELS
                or result["level"] != LEVELS[severity]):
            raise ValueError("Malformed finding evidence.")
        counts[severity] += 1
        rules[rule] += 1
    expected = int(bool(counts["high"] or counts["critical"]))
    if (type(exit_code) is not int or exit_code != expected
            or type(invocations[0]["exitCode"]) is not int
            or invocations[0]["exitCode"] != expected
            or props["status"] != ("fail" if expected else "pass")):
        raise ValueError("Exit status disagrees with finding evidence.")
    return {"audit_status": props["status"], "files_scanned": props["filesScanned"],
            "engines": sorted(statuses), "findings_by_severity": dict(sorted(counts.items())),
            "findings_by_rule": dict(sorted(rules.items())),
            "quality_gate_passed": expected == 0}


def main() -> int:
    try:
        summary = validate(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")),
                           int(sys.argv[2]))
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
        print("Multi-engine self-audit evidence missing, invalid or incomplete.", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2, ensure_ascii=True))
    if summary["findings_by_rule"].get("MYPY-import-not-found", 0):
        print("Locked self-audit could not resolve all imports.", file=sys.stderr)
        return 1
    print("Multi-engine evidence complete; findings require review.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
