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
RULES_DOC = Path(__file__).resolve().parents[1] / "docs" / "rules.md"
LABEL_FIELDS = {"lines", "rationale"}
REVIEW_FIELDS = {"reviewer_id", "attests_independent", "revisions"}
MAX_REVIEW_BYTES = 2 * 1024 * 1024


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


def compare(root, submission, manifest_path=historical.MANIFEST):
    form, provisional = prepare(root, manifest_path)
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
    parser.add_argument("--review", type=Path, help="Compare a completed review instead of exporting a form")
    args = parser.parse_args(argv)
    try:
        if args.review is None:
            form, _ = prepare(args.sources, args.manifest)
            print(json.dumps(form, indent=2, sort_keys=True, allow_nan=False))
            return 0
        report = compare(args.sources, read_submission(args.review), args.manifest)
    except (OSError, ValueError, SyntaxError, RuntimeError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return int(report["agreed_revisions"] != report["revision_count"])


if __name__ == "__main__":
    sys.exit(main())
