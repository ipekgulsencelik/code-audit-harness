"""Reject incomplete or cyclic self-audit evidence independently of risk threshold."""
import json
from pathlib import Path
import sys


def validate(document):
    if document.get("version") != "2.1.0":
        raise ValueError("Unexpected SARIF version.")
    runs = document["runs"]
    if len(runs) != 1:
        raise ValueError("Expected exactly one audit run.")
    run = runs[0]
    props = run["properties"]
    if props["status"] != "pass" or props["filesScanned"] < 1:
        raise ValueError("Self-audit did not pass.")
    if props["engineStatus"].get("module-graph") != "completed":
        raise ValueError("Module graph evidence missing.")
    if any(result["ruleId"] == "ARC003" for result in run["results"]):
        raise ValueError("Static module dependency cycle detected.")


def main():
    document = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    validate(document)
    print("Self-audit evidence validated.")


if __name__ == "__main__":
    main()
