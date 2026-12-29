"""Run the fixed trusted suites and write reports into a fresh directory."""
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from codeaudit.presentation.mutation_summary import LABELS, parse_summary
from scripts.mutation_review import PROFILES, evaluate


def collect(name: str) -> dict:
    try:
        files = {path: (ROOT / path).read_bytes() for path in PROFILES[name].files}
        return evaluate(files, extended=True, name=name)
    except (OSError, ValueError, SyntaxError, KeyError, TypeError, subprocess.SubprocessError):
        return {"status": "incomplete", "score": None}


def main(output: Path) -> int:
    output.mkdir()
    profiles: dict[str, dict[str, int] | None] = {}
    for name in LABELS:
        report = collect(name)
        (output / f"{name}.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        profiles[name] = None if report["score"] is None else {
            "killed": report["killed"], "survived": report["survived"]}
    data = json.dumps({"version": 2, "profiles": profiles}).encode()
    summary = parse_summary(data)
    (output / "summary.json").write_bytes(data)
    print("## CodeAudit mutation testing\n\n| Profile | Detected | Survived | Score |")
    print("|---|---:|---:|---:|")
    for label, row in summary.table():
        cells = "Incomplete | — | N/A" if row is None else f"{row.killed}/{row.total} | {row.survived} | {row.score}"
        print(f"| {label} | {cells} |")
    return 2 if summary.overall is None else 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
