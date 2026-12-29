"""Offline, line-level evaluation of explicitly documented upstream test fixes."""

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import TYPE_CHECKING

from codeaudit.domain.ast_rules import analyze_ast, default_strategies

if TYPE_CHECKING or __package__:
    from .benchmark_real_projects import matches, read_source, RULES
else:
    from benchmark_real_projects import matches, read_source, RULES


SCHEMA = "historical-test-fixes-v1"
LABEL_STATUS = "upstream_fix_and_provisional_line_review"
MANIFEST = Path(__file__).with_name("benchmark_historical_fixes.json")
PHASES = ("before", "after")


def valid_lines(lines):
    return (
        isinstance(lines, list)
        and all(type(line) is int and line > 0 for line in lines)
        and lines == sorted(set(lines))
    )


def validate_revision(revision, phase):
    if not isinstance(revision, dict) or revision.keys() != {
        "commit", "blob", "sha256", "expected_lines",
    }:
        raise ValueError("Invalid revision fields")
    for field, width in (("commit", 40), ("blob", 40), ("sha256", 64)):
        if not matches(revision[field], rf"[0-9a-f]{{{width}}}"):
            raise ValueError(f"Invalid revision {field}")
    lines = revision["expected_lines"]
    if not valid_lines(lines) or bool(lines) != (phase == "before"):
        raise ValueError("Expected positive before lines and no after lines")


def validate_pair_identity(pair):
    if not matches(pair["project"], r"[A-Za-z0-9_][A-Za-z0-9_-]*"):
        raise ValueError("Invalid project")
    if not matches(pair["repo"], r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"):
        raise ValueError("Invalid repository")
    if pair["repo"].split("/")[1] != pair["project"]:
        raise ValueError("Repository and project directory disagree")
    if not matches(pair["path"], r"(?:[A-Za-z0-9_-]+/)*tests/(?:[A-Za-z0-9_-]+/)*(?:test_[A-Za-z0-9_]+|[A-Za-z0-9_]+_test)\.py"):
        raise ValueError("Invalid test path")


def validate_pair(pair):
    if not isinstance(pair, dict) or pair.keys() != {
        "project", "repo", "path", "rule", "before", "after", "rationale",
    }:
        raise ValueError("Invalid pair fields")
    validate_pair_identity(pair)
    if pair["rule"] not in RULES:
        raise ValueError("Unsupported target rule")
    if not isinstance(pair["rationale"], str) or not pair["rationale"].strip():
        raise ValueError("Missing upstream fix rationale")
    for phase in PHASES:
        validate_revision(pair[phase], phase)
    for field in ("commit", "blob", "sha256"):
        if pair["before"][field] == pair["after"][field]:
            raise ValueError("Before and after revisions must differ")


def validate_manifest(manifest):
    if not isinstance(manifest, dict) or manifest.keys() != {
        "schema", "label_status", "selection", "pairs",
    }:
        raise ValueError("Invalid manifest fields")
    if manifest["schema"] != SCHEMA or manifest["label_status"] != LABEL_STATUS:
        raise ValueError("Unsupported schema or label status")
    if not isinstance(manifest["selection"], str) or not manifest["selection"].strip():
        raise ValueError("Missing selection method")
    return validate_pairs(manifest["pairs"])


def validate_pairs(pairs):
    if not isinstance(pairs, list) or not pairs:
        raise ValueError("Expected nonempty pair list")
    projects: set[str] = set()
    for pair in pairs:
        validate_pair(pair)
        if pair["project"].casefold() in projects:
            raise ValueError("Duplicate project directory")
        projects.add(pair["project"].casefold())
    return pairs


def get_source(root, pair, phase):
    project = root / pair["project"]
    if project.resolve() != project:
        raise ValueError(f"Symlinked project: {project}")
    revision = pair[phase]
    return read_source(project, {**revision, "project": phase, "path": pair["path"]})


def evaluate_revision(root, pair, phase, strategies):
    revision = pair[phase]
    source = get_source(root, pair, phase)
    expected: set[int] = set(revision["expected_lines"])
    if any(line > len(source.splitlines()) for line in expected):
        raise ValueError("Expected line outside pinned source")
    findings = analyze_ast(source, pair["path"], strategies)
    if any(f.rule == "PY001" for f in findings):
        raise ValueError(f"Unparseable historical source: {pair['repo']} {phase}")
    actual = {f.line for f in findings if f.rule == pair["rule"]}
    return {
        "commit": revision["commit"],
        "sha256": revision["sha256"],
        "expected_lines": sorted(expected),
        "actual_lines": sorted(actual),
        "matched_lines": sorted(expected & actual),
        "missed_lines": sorted(expected - actual),
        "unexpected_lines": sorted(actual - expected),
        "out_of_scope_rules": sorted({f.rule for f in findings if f.rule != pair["rule"]}),
    }


def evaluate_pair(root, pair, strategies):
    revisions = {phase: evaluate_revision(root, pair, phase, strategies) for phase in PHASES}
    exact = all(not row["missed_lines"] and not row["unexpected_lines"] for row in revisions.values())
    return {
        "repo": pair["repo"], "path": pair["path"], "rule": pair["rule"],
        "exact": exact, **revisions,
    }


def summarize(rows):
    revisions = [row[phase] for row in rows for phase in PHASES]
    return {
        "pairs": len(rows),
        "exact_pairs": sum(row["exact"] for row in rows),
        "matched_lines": sum(len(row["matched_lines"]) for row in revisions),
        "missed_lines": sum(len(row["missed_lines"]) for row in revisions),
        "unexpected_lines": sum(len(row["unexpected_lines"]) for row in revisions),
    }


def by_rule_summary(rows):
    covered = sorted({row["rule"] for row in rows})
    return {
        "by_rule": {
            rule: summarize([row for row in rows if row["rule"] == rule])
            for rule in covered
        },
        "uncovered_rules": sorted(set(RULES) - set(covered)),
    }


def run(root, manifest_path=MANIFEST):
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    pairs = validate_manifest(manifest)
    root = root.resolve(strict=True)
    strategies = default_strategies(True)
    rows = [evaluate_pair(root, pair, strategies) for pair in pairs]
    return {
        "schema": SCHEMA,
        "label_status": LABEL_STATUS,
        "selection": manifest["selection"],
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "scope": "exact target-rule lines in pinned before/after source files only",
        "observations": rows,
        **summarize(rows),
        **by_rule_summary(rows),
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
    return int(result["exact_pairs"] != result["pairs"])


if __name__ == "__main__":
    sys.exit(main())
