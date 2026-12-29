"""Prepare label-blind historical review forms and compare submitted labels offline."""

import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING or __package__:
    from . import benchmark_historical_fixes as historical
else:
    import benchmark_historical_fixes as historical


SCHEMA = "historical-independent-review-v1"
REPORT_SCHEMA = "historical-review-agreement-v1"
PANEL_SCHEMA = "historical-review-panel-v1"
RULES_DOC = Path(__file__).resolve().parents[1] / "docs" / "rules.md"
LABEL_FIELDS = {"lines", "rationale"}
REVIEW_FIELDS = {"reviewer_id", "attests_independent", "revisions"}
MAX_REVIEW_BYTES = 2 * 1024 * 1024
MAX_REVIEWERS = 20
PANEL_STATES = ("unanimous_agreement", "unanimous_disagreement", "conflict", "undecidable")


def source_record(root, pair, phase):
    revision = pair[phase]
    source = historical.get_source(root, pair, phase)
    # Parse only; never import or execute upstream source.
    ast.parse(source, filename=pair["path"])
    count = len(source.splitlines())
    if any(line > count for line in revision["expected_lines"]):
        raise ValueError("Provisional label outside pinned source")
    return {
        "repo": pair["repo"],
        "path": pair["path"],
        "rule": pair["rule"],
        "commit": revision["commit"],
        "blob": revision["blob"],
        "sha256": revision["sha256"],
        "line_count": count,
    }


def revision_key(record):
    return (record["repo"], record["path"], record["rule"], record["commit"])


def prepare(root, manifest_path=historical.MANIFEST):
    """Return the review form and a private expected-label index, not predictions."""
    raw = manifest_path.read_bytes()
    pairs = historical.validate_manifest(json.loads(raw))
    root = root.resolve(strict=True)
    provisional = {}
    records = []
    for pair in pairs:
        for phase in historical.PHASES:
            record = source_record(root, pair, phase)
            provisional[revision_key(record)] = pair[phase]["expected_lines"]
            records.append({**record, "lines": None, "rationale": ""})
    form = {
        "schema": SCHEMA,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "rules_sha256": hashlib.sha256(RULES_DOC.read_bytes()).hexdigest(),
        "reviewer_id": "",
        "attests_independent": False,
        "revisions": sorted(records, key=revision_key),
    }
    return form, provisional


def nonblank(value):
    return isinstance(value, str) and bool(value.strip())


def check_header(form, submission):
    if not isinstance(submission, dict) or submission.keys() != form.keys():
        raise ValueError("Invalid review form fields")
    if any(submission[key] != form[key] for key in form.keys() - REVIEW_FIELDS):
        raise ValueError("Stale or modified review identity")
    if not nonblank(submission["reviewer_id"]) or submission["attests_independent"] is not True:
        raise ValueError("Reviewer ID and independence attestation required")
    if not isinstance(submission["revisions"], list):
        raise ValueError("Invalid revision list")
    if len(submission["revisions"]) != len(form["revisions"]):
        raise ValueError("Incomplete or duplicate revision list")


def record_identity(record):
    return json.dumps(
        {key: record[key] for key in record.keys() - LABEL_FIELDS}, sort_keys=True,
    )


def validate_record(record, expected_record):
    if not isinstance(record, dict) or record.keys() != expected_record.keys():
        raise ValueError("Invalid revision fields")
    # Canonical JSON preserves types (Python equality otherwise equates True and 1).
    if record_identity(record) != record_identity(expected_record):
        raise ValueError("Modified, duplicate or out-of-order revision identity")
    if not nonblank(record["rationale"]):
        raise ValueError("Every revision requires a reviewer rationale")
    lines = record["lines"]
    if lines is not None:
        if not historical.valid_lines(lines) or any(line > record["line_count"] for line in lines):
            raise ValueError("Invalid review line labels")


def compare_record(record, provisional):
    """Keep undecidable reviews separate from exact and differing line sets."""
    lines = record["lines"]
    agreed = None if lines is None else lines == provisional
    return {
        **record,
        "provisional_lines": provisional,
        "agreed": agreed,
        "reviewer_only_lines": None if lines is None else sorted(set(lines) - set(provisional)),
        "provisional_only_lines": None if lines is None else sorted(set(provisional) - set(lines)),
    }


def compare_prepared(form, provisional, submission):
    check_header(form, submission)
    rows = []
    for expected_record, record in zip(form["revisions"], submission["revisions"], strict=True):
        validate_record(record, expected_record)
        rows.append(compare_record(record, provisional[revision_key(expected_record)]))
    return {
        "schema": REPORT_SCHEMA,
        "manifest_sha256": form["manifest_sha256"],
        "rules_sha256": form["rules_sha256"],
        "reviewer_id": submission["reviewer_id"],
        "independence": "self_attested_not_verified",
        "label_status": historical.LABEL_STATUS,
        "revision_count": len(rows),
        "agreed_revisions": sum(row["agreed"] is True for row in rows),
        "disagreed_revisions": sum(row["agreed"] is False for row in rows),
        "undecidable_revisions": sum(row["agreed"] is None for row in rows),
        "observations": rows,
    }


def compare(root, submission, manifest_path=historical.MANIFEST):
    form, provisional = prepare(root, manifest_path)
    return compare_prepared(form, provisional, submission)


def panel_observation(records, provisional):
    """Classify exact line sets without majority voting or imputing unknowns."""
    decided = {tuple(record["lines"]) for record in records if record["lines"] is not None}
    unknown = sum(record["lines"] is None for record in records)
    if len(decided) > 1:
        state = "conflict"
    elif unknown:
        state = "undecidable"
    elif next(iter(decided)) == tuple(provisional):
        state = "unanimous_agreement"
    else:
        state = "unanimous_disagreement"
    return {
        "state": state,
        "decided_reviewers": len(records) - unknown,
        "undecidable_reviewers": unknown,
        "provisional_lines": provisional,
        "unanimous_lines": list(next(iter(decided))) if state.startswith("unanimous_") else None,
    }


def panel_reports(form, provisional, submissions):
    reports = []
    reviewer_ids = set()
    for submission in submissions:
        report = compare_prepared(form, provisional, submission)
        identity = report["reviewer_id"].strip().casefold()
        if identity in reviewer_ids:
            raise ValueError("Duplicate reviewer ID in panel")
        reviewer_ids.add(identity)
        reports.append(report)
    return sorted(reports, key=lambda report: report["reviewer_id"].strip().casefold())


def panel_row(record, expected_lines, reports, index):
    judgments = [
        {
            "reviewer_id": report["reviewer_id"],
            "lines": report["observations"][index]["lines"],
            "rationale": report["observations"][index]["rationale"],
        }
        for report in reports
    ]
    return {
        **{field: value for field, value in record.items() if field not in LABEL_FIELDS},
        **panel_observation(judgments, expected_lines),
        "judgments": judgments,
    }


def compare_panel(root, submissions, manifest_path=historical.MANIFEST):
    """Validate multiple forms against one pinned source and rule snapshot."""
    if not 2 <= len(submissions) <= MAX_REVIEWERS:
        raise ValueError(f"Panel requires 2-{MAX_REVIEWERS} reviews")
    form, provisional = prepare(root, manifest_path)
    reports = panel_reports(form, provisional, submissions)
    rows = [
        panel_row(record, provisional[revision_key(record)], reports, i)
        for i, record in enumerate(form["revisions"])
    ]
    return {
        "schema": PANEL_SCHEMA,
        "manifest_sha256": form["manifest_sha256"],
        "rules_sha256": form["rules_sha256"],
        "reviewer_ids": [report["reviewer_id"] for report in reports],
        "independence": "self_attested_not_verified",
        "label_status": historical.LABEL_STATUS,
        "revision_count": len(rows),
        "state_counts": {state: sum(row["state"] == state for row in rows) for state in PANEL_STATES},
        "observations": rows,
    }


def unique_fields(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate review field: {key}")
        obj[key] = value
    return obj


def read_submission(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_REVIEW_BYTES + 1)
    if len(raw) > MAX_REVIEW_BYTES:
        raise ValueError("Review exceeds size limit")
    return json.loads(raw, object_pairs_hook=unique_fields)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", required=True, type=Path)
    parser.add_argument("--manifest", type=Path, default=historical.MANIFEST)
    parser.add_argument("--review", type=Path, action="append",
                        help="Compare completed reviews; repeat for a panel")
    args = parser.parse_args(argv)
    try:
        if args.review is None:
            form, _ = prepare(args.sources, args.manifest)
            print(json.dumps(form, indent=2, sort_keys=True, allow_nan=False))
            return 0
        if len(args.review) > MAX_REVIEWERS:
            raise ValueError(f"At most {MAX_REVIEWERS} reviews are supported")
        submissions = [read_submission(path) for path in args.review]
        if len(submissions) == 1:
            report = compare(args.sources, submissions[0], args.manifest)
            agreed_count = report["agreed_revisions"]
        else:
            report = compare_panel(args.sources, submissions, args.manifest)
            agreed_count = report["state_counts"]["unanimous_agreement"]
    except (OSError, ValueError, SyntaxError, RuntimeError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return int(agreed_count != report["revision_count"])


if __name__ == "__main__":
    sys.exit(main())
