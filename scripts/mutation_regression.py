"""Compare trusted mutation reports with a reviewed, versioned reference."""
from hashlib import sha256
import json
from pathlib import Path
import sys

BASELINE = Path(__file__).resolve().parents[1] / "config/mutation-baseline.json"
NAMES = ("evidence", "budget", "verdict", "solid", "ast", "quality")
FIELDS = ("family", "line", "byte_column", "before", "after")


def _validated_sites(report: dict, rows: list[dict]) -> list[tuple]:
    sites = [tuple(row[key] for key in FIELDS) for row in rows]
    if (report["schema_version"] != 2 or not 1 <= len(rows) <= 64
            or len(set(sites)) != len(rows) or report["total"] != len(rows)
            or any(row["outcome"] not in ("killed", "survived") for row in rows)):
        raise ValueError("Invalid mutation plan")
    return sites


def snapshot(report: dict) -> dict | None:
    if report.get("score") is None or report.get("error") != 0:
        return None
    rows = report["mutations"]
    target = report["target"]
    sites = _validated_sites(report, rows)
    survivors = sorted(i for i, row in enumerate(rows) if row["outcome"] == "survived")
    if report["killed"] != len(rows) - len(survivors) or report["survived"] != len(survivors):
        raise ValueError("Inconsistent mutation counts")
    identity = [target, report["input_sha256"][target], sites]
    return {"plan": sha256(json.dumps(identity).encode()).hexdigest(),
            "total": len(rows), "survivors": survivors}


def _validated_reference(base: dict) -> tuple[int, list[int]]:
    total, old = base["total"], base["survivors"]
    if (type(total) is not int or not 1 <= total <= 64 or not isinstance(old, list)
            or any(type(i) is not int or not 0 <= i < total for i in old)
            or len(old) != len(set(old)) or not isinstance(base["plan"], str)
            or len(base["plan"]) != 64):
        raise ValueError("Invalid reference profile")
    return total, old


def compare(base: dict, current: dict | None) -> dict:
    total, old = _validated_reference(base)
    result: dict = {"baseline": f"{total - len(old)}/{total}", "current": "N/A",
                    "status": "incomplete", "new_survivors": None}
    if current is None:
        return result
    count, new = current["total"], current["survivors"]
    result["current"] = f"{count - len(new)}/{count}"
    if base["plan"] != current["plan"] or count != total:
        result["status"] = "plan changed"
        if len(new) * total > len(old) * count:
            result["status"] = "plan changed, lower rate"
        return result
    lost = sorted(set(new) - set(old))
    result["new_survivors"] = lost
    result["status"] = "regression" if lost else "improved" if len(new) < len(old) else "stable"
    return result


def main(directory: Path, baseline: Path = BASELINE) -> int:
    reference = json.loads(baseline.read_bytes())
    if reference["version"] != 1 or set(reference["profiles"]) != set(NAMES):
        raise ValueError("Invalid mutation baseline")
    profiles = {}
    results = {}
    print("## Mutation regression check\n\n| Profile | Baseline | Current | Result |")
    print("|---|---:|---:|---|")
    for name in NAMES:
        report = json.loads((directory / f"{name}.json").read_bytes())
        profiles[name] = snapshot(report)
        row = compare(reference["profiles"][name], profiles[name])
        results[name] = row
        status = row["status"]
        print(f"| {name} | {row['baseline']} | {row['current']} | {status} |")
        if status not in ("stable", "improved"):
            print(f"::warning title=Mutation check::{name} - {status} "
                  f"({row['baseline']} to {row['current']})", file=sys.stderr)
        for index in row["new_survivors"] or []:
            site = report["mutations"][index]
            print(f"::warning title=New survivor::{name} line {int(site['line'])}, "
                  f"column {int(site['byte_column'])}", file=sys.stderr)
    (directory / "regression.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    if None in profiles.values():
        return 2
    candidate = {"version": 1, "profiles": profiles}
    (directory / "candidate.json").write_text(json.dumps(candidate, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
