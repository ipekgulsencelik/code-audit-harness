"""Run four Test Intelligence evaluations without pooling their denominators."""

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING or __package__:
    from . import benchmark_evaluation as synthetic
    from . import benchmark_historical_fixes as historical
    from . import benchmark_real_projects as real
    from . import benchmark_tst008_boundaries as boundary
else:
    import benchmark_evaluation as synthetic
    import benchmark_historical_fixes as historical
    import benchmark_real_projects as real
    import benchmark_tst008_boundaries as boundary


SCHEMA = "test-intelligence-calibration-bundle-v1"
RULES_DOC = Path(__file__).resolve().parents[1] / "docs" / "rules.md"


def run(real_root, historical_root, boundary_root, repeats=1):
    """Recompute every suite on its own pinned inputs; never ingest saved scores."""
    if type(repeats) is not int or not 1 <= repeats <= 100:
        raise ValueError("Choose 1 to 100 timed passes")
    real_report = real.run(real_root)
    historical_report = historical.run(historical_root)
    boundary_report = boundary.run(boundary_root)
    synthetic_report = synthetic.measure(repeats, "test-intelligence")
    agreement = {
        "synthetic": not synthetic_report["mismatches"],
        "real_project": not real_report["mismatches"],
        "historical": historical_report["exact_pairs"] == historical_report["pairs"],
        "scope_boundary": boundary_report["unexpected_control_line_count"] == 0,
    }
    return {
        "schema": SCHEMA,
        "rules_sha256": hashlib.sha256(RULES_DOC.read_bytes()).hexdigest(),
        "scope": "separate synthetic, file/rule, historical-line and scope-boundary evaluations",
        "label_status": "authored_or_provisional_not_independently_adjudicated",
        "agreement_by_suite": agreement,
        "all_suites_match_expected_labels": all(agreement.values()),
        "historical_uncovered_rules": historical_report["uncovered_rules"],
        "unreviewed_boundary_tst008_lines": boundary_report["unreviewed_tst008_line_count"],
        "reports": {
            "synthetic": synthetic_report,
            "real_project": real_report,
            "historical": historical_report,
            "scope_boundary": boundary_report,
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--real-sources", type=Path, required=True)
    parser.add_argument("--historical-sources", type=Path, required=True)
    parser.add_argument("--boundary-sources", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=1, help="Timed synthetic passes (1–100)")
    args = parser.parse_args(argv)
    try:
        report = run(args.real_sources, args.historical_sources, args.boundary_sources, args.repeats)
    except (OSError, ValueError, RuntimeError, SyntaxError, OverflowError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return int(not report["all_suites_match_expected_labels"])


if __name__ == "__main__":
    sys.exit(main())
