"""Offline scope-boundary controls, separate from positive historical fixes."""

import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys
from typing import TYPE_CHECKING

from codeaudit.domain.ast_rules import analyze_ast, default_strategies

if TYPE_CHECKING or __package__:
    from . import benchmark_historical_fixes as historical
    from .benchmark_real_projects import matches, read_source
else:
    import benchmark_historical_fixes as historical
    from benchmark_real_projects import matches, read_source


SCHEMA = "tst008-scope-boundaries-v1"
LABEL_STATUS = "provisional_scope_review_not_defect_truth"
MANIFEST = Path(__file__).with_name("benchmark_tst008_boundaries.json")
RULE = "TST008"
CASE_FIELDS = {
    "project", "repo", "path", "commit", "fix", "blob", "sha256",
    "control_lines", "scope_rationale",
}


def validate_case(case):
    if not isinstance(case, dict) or case.keys() != CASE_FIELDS:
        raise ValueError("Invalid boundary case fields")
    historical.validate_pair_identity(case)
    for field, width in (("commit", 40), ("fix", 40), ("blob", 40), ("sha256", 64)):
        if not matches(case[field], rf"[0-9a-f]{{{width}}}"):
            raise ValueError(f"Invalid {field}")
    if case["commit"] == case["fix"]:
        raise ValueError("Source and fix commits must differ")
    if not historical.valid_lines(case["control_lines"]) or not case["control_lines"]:
        raise ValueError("Expected nonempty sorted unique control lines")
    if not isinstance(case["scope_rationale"], str) or not case["scope_rationale"].strip():
        raise ValueError("Missing scope rationale")


def validate_header(manifest):
    if not isinstance(manifest, dict) or manifest.keys() != {
        "schema", "label_status", "selection", "cases",
    }:
        raise ValueError("Invalid boundary manifest fields")
    if manifest["schema"] != SCHEMA or manifest["label_status"] != LABEL_STATUS:
        raise ValueError("Unsupported boundary schema or label status")
    if not isinstance(manifest["selection"], str) or not manifest["selection"].strip():
        raise ValueError("Missing selection method")


def validate_manifest(manifest):
    validate_header(manifest)
    cases = manifest["cases"]
    if not isinstance(cases, list) or not cases:
        raise ValueError("Expected nonempty boundary cases")
    projects = set()
    for case in cases:
        validate_case(case)
        key = case["project"].casefold()
        if key in projects:
            raise ValueError("Duplicate project directory")
        projects.add(key)
    return cases


def evaluate_case(root, case, strategies):
    source = read_source(root, case)
    tree = ast.parse(source, filename=case["path"])
    handlers = {node.lineno for node in ast.walk(tree) if isinstance(node, ast.ExceptHandler)}
    controls = set(case["control_lines"])
    if not controls <= handlers:
        raise ValueError(f"Control line is not an exception handler: {case['repo']}")
    findings = analyze_ast(source, case["path"], strategies)
    if any(finding.rule == "PY001" for finding in findings):
        raise ValueError(f"Unparseable boundary source: {case['repo']}")
    actual = {finding.line for finding in findings if finding.rule == RULE}
    unexpected = controls & actual
    return {
        **case,
        "excluded_control_lines": sorted(controls - actual),
        "unexpected_control_lines": sorted(unexpected),
        "unreviewed_tst008_lines": sorted(actual - controls),
        "other_rule_ids": sorted({finding.rule for finding in findings if finding.rule != RULE}),
    }


def run(root, manifest_path=MANIFEST):
    raw = manifest_path.read_bytes()
    manifest = json.loads(raw)
    cases = validate_manifest(manifest)
    root = root.resolve(strict=True)
    strategies = default_strategies(True)
    rows = [evaluate_case(root, case, strategies) for case in cases]
    return {
        "schema": SCHEMA,
        "label_status": LABEL_STATUS,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "selection": manifest["selection"],
        "scope": "selected out-of-scope handler lines only; not negative defect truth",
        "rule": RULE,
        "case_count": len(rows),
        "control_line_count": sum(len(row["control_lines"]) for row in rows),
        "excluded_control_line_count": sum(len(row["excluded_control_lines"]) for row in rows),
        "unexpected_control_line_count": sum(len(row["unexpected_control_lines"]) for row in rows),
        "unreviewed_tst008_line_count": sum(len(row["unreviewed_tst008_lines"]) for row in rows),
        "observations": rows,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    args = parser.parse_args(argv)
    try:
        report = run(args.sources, args.manifest)
    except (OSError, ValueError, SyntaxError, RuntimeError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return int(bool(report["unexpected_control_line_count"]))


if __name__ == "__main__":
    sys.exit(main())
