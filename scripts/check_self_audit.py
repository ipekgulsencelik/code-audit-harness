"""Check the harness's own SARIF evidence, not general SARIF validity."""
import json
from pathlib import Path
import sys


def _validate_properties(props):
    if (props["status"] != "pass" or props["scope"] != "python-snapshot"
            or type(props["filesScanned"]) is not int or props["filesScanned"] < 1):
        raise ValueError("Self-audit did not pass.")
    statuses = props["engineStatus"]
    if any(statuses.get(name) != "completed" for name in ("builtin", "module-graph")):
        raise ValueError("Required engine evidence missing.")
    if any(status != "completed" for status in statuses.values()):
        raise ValueError("Incomplete engine evidence.")


def _validate_invocations(invocations):
    if (len(invocations) != 1 or invocations[0]["executionSuccessful"] is not True
            or invocations[0]["exitCode"] != 0
            or invocations[0]["toolExecutionNotifications"]):
        raise ValueError("Incomplete invocation evidence.")


def _validate_results(results):
    if not isinstance(results, list):
        raise ValueError("Invalid results.")
    if any(result["ruleId"] in {"ARC001", "ARC002", "ARC003", "MOD001"}
           or result["properties"]["severity"] in {"high", "critical"}
           or result["level"] == "error" for result in results):
        raise ValueError("Blocking architecture or security finding.")


def validate(document):
    if document.get("version") != "2.1.0":
        raise ValueError("Unexpected SARIF version.")
    runs = document["runs"]
    if not isinstance(runs, list) or len(runs) != 1:
        raise ValueError("Expected one audit run.")
    run = runs[0]
    _validate_properties(run["properties"])
    _validate_invocations(run["invocations"])
    _validate_results(run["results"])


def main():
    document = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    validate(document)
    print("Self-audit evidence validated.")


if __name__ == "__main__":
    main()
