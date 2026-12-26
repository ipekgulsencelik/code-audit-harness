"""Offline, provisional file-level calibration on pinned public Python sources."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import TYPE_CHECKING

from codeaudit.domain.ast_rules import analyze_ast, default_strategies

if TYPE_CHECKING or __package__:
    from .test_ast_benchmark import score
else:
    from test_ast_benchmark import score


SCHEMA = "real-test-intelligence-v1"
LABEL_STATUS = "provisional_ai_source_review"
RULES = tuple(f"TST{i:03d}" for i in range(1, 11))
MANIFEST = Path(__file__).with_name("benchmark_real_projects.json")
MAX_SOURCE_BYTES = 256 * 1024
CASE_KEYS = {
    "project", "repo", "commit", "path", "blob", "sha256", "expected", "label_rationale",
}


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def valid_labels(labels):
    return (
        isinstance(labels, list)
        and all(isinstance(rule, str) and rule in RULES for rule in labels)
        and labels == sorted(set(labels))
    )


def validate_provenance(case):
    if not matches(case["project"], r"[A-Za-z0-9_][A-Za-z0-9_-]*"):
        raise ValueError("Invalid project directory")
    if not matches(case["repo"], r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"):
        raise ValueError("Invalid repository")
    if case["repo"].split("/")[1] != case["project"]:
        raise ValueError("Repository and project directory disagree")
    if not matches(case["path"], r"tests/test_[A-Za-z0-9_]+\.py"):
        raise ValueError("Invalid test path")
    for field, width in (("commit", 40), ("blob", 40), ("sha256", 64)):
        if not matches(case[field], rf"[0-9a-f]{{{width}}}"):
            raise ValueError(f"Invalid {field}")


def validate_case(case):
    if not isinstance(case, dict) or case.keys() != CASE_KEYS:
        raise ValueError("Invalid case fields")
    validate_provenance(case)
    if not valid_labels(case["expected"]):
        raise ValueError("Expected sorted unique in-scope rule IDs")
    if not isinstance(case["label_rationale"], str) or not case["label_rationale"].strip():
        raise ValueError("Missing label rationale")


def validate_header(manifest):
    if not isinstance(manifest, dict) or manifest.keys() != {
        "schema", "label_status", "selection", "cases",
    }:
        raise ValueError("Invalid manifest fields")
    if manifest["schema"] != SCHEMA or manifest["label_status"] != LABEL_STATUS:
        raise ValueError("Unsupported schema or label status")
    if not isinstance(manifest["selection"], str) or not manifest["selection"].strip():
        raise ValueError("Missing selection method")


def validate_manifest(manifest):
    validate_header(manifest)
    cases = manifest["cases"]
    if not isinstance(cases, list) or not cases:
        raise ValueError("Expected nonempty case list")
    identities = set()
    projects: dict[str, tuple[str, str]] = {}
    for case in cases:
        validate_case(case)
        identity = (case["project"], case["path"])
        if identity in identities:
            raise ValueError("Duplicate case")
        identities.add(identity)
        revision = (case["repo"], case["commit"])
        if projects.setdefault(case["project"], revision) != revision:
            raise ValueError("Conflicting project revision")
    return cases


def read_source(root, case):
    project = root / case["project"]
    path = project / case["path"]
    if project.resolve() != project or path.resolve() != path or not path.is_file():
        raise ValueError(f"Missing, nonregular or symlinked source: {path}")
    with path.open("rb") as stream:
        raw = stream.read(MAX_SOURCE_BYTES + 1)
    if len(raw) > MAX_SOURCE_BYTES:
        raise ValueError(f"Source exceeds limit: {path}")
    if hashlib.sha256(raw).hexdigest() != case["sha256"]:
        raise ValueError(f"SHA-256 mismatch: {path}")
    # The Git blob ID provides a second provenance check, not a security primitive.
    blob = hashlib.sha1(
        b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw,
        usedforsecurity=False,
    ).hexdigest()
    if blob != case["blob"]:
        raise ValueError(f"Git blob mismatch: {path}")
    return raw.decode("utf-8")


def scan_case(root, case, strategies):
    path = f"{case['project']}/{case['path']}"
    findings = analyze_ast(read_source(root, case), case["path"], strategies)
    identifiers = {finding.rule for finding in findings}
    if "PY001" in identifiers:
        raise ValueError(f"Unparseable source: {path}")
    return {
        "project": case["project"],
        "repo": case["repo"],
        "commit": case["commit"],
        "path": case["path"],
        "sha256": case["sha256"],
        "expected": case["expected"],
        "actual": sorted(identifiers.intersection(RULES)),
        "out_of_scope": sorted(identifiers.difference(RULES)),
    }


def rule_scores(expected, actual, size):
    return {
        rule: score(
            {i for i, r in expected if r == rule},
            {i for i, r in actual if r == rule},
            size,
        )
        for rule in RULES
    }


def evaluate(rows):
    expected = {(i, rule) for i, row in enumerate(rows) for rule in row["expected"]}
    actual = {(i, rule) for i, row in enumerate(rows) for rule in row["actual"]}
    return {
        "micro": score(expected, actual, len(rows) * len(RULES)),
        "by_rule": rule_scores(expected, actual, len(rows)),
        "mismatches": [row for row in rows if row["actual"] != row["expected"]],
    }


def run(root, manifest_path=MANIFEST):
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    cases = validate_manifest(manifest)
    root = root.resolve(strict=True)
    strategies = default_strategies(True)
    rows = [scan_case(root, case, strategies) for case in cases]
    return {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "label_status": LABEL_STATUS,
        "selection": manifest["selection"],
        "scope": "file/rule presence; provisional labels; TST001-TST010 only",
        "rules": list(RULES),
        "case_count": len(rows),
        "project_count": len({case["project"] for case in cases}),
        "observations": rows,
        **evaluate(rows),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", required=True, type=Path)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    args = parser.parse_args(argv)
    try:
        result = run(args.sources, args.manifest)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    return int(bool(result["mismatches"]))


if __name__ == "__main__":
    sys.exit(main())
