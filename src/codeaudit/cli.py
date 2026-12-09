import argparse
import json
from pathlib import Path
from .models import Severity
from .scanner import scan
from .git_scan import scan_git
from .sarif import to_sarif
from .engines import ENGINES, verify
from .dependencies import audit_dependencies


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Static Python audit. Target code is never imported or executed.")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--fail-on", choices=[s.name.lower() for s in Severity], default="high")
    parser.add_argument("--require-tests", action="store_true", help="Require a conventionally named test file (not execution).")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument("--git-base", help="Compare committed HEAD with this base commit/ref; ignores working tree.")
    parser.add_argument('--engine', choices=ENGINES, action='append', default=[],
                        help='Opt in to an installed static engine; repeat to select several.')
    parser.add_argument("--dependency-lock", help="Explicit online PyPI advisory lookup of a relative pinned inventory")
    parser.add_argument('--design-checks', action='store_true', help='Opt in to architecture and test-quality heuristics.')
    args = parser.parse_args(argv)
    if args.git_base is not None and args.dependency_lock is not None:
        parser.error("--dependency-lock requires directory mode")
    if args.git_base is not None and args.engine:
        parser.error('--engine currently requires directory mode')
    if args.git_base is not None and args.require_tests:
        parser.error("--require-tests requires a directory-wide scan; incompatible with --git-base")
    severity = Severity[args.fail_on.upper()]
    report = (scan_git(Path(args.path), args.git_base, severity, args.design_checks) if args.git_base is not None
              else verify(Path(args.path), severity, args.require_tests, tuple(args.engine), args.design_checks) if args.engine
              else scan(Path(args.path), severity, args.require_tests, args.design_checks))
    if args.dependency_lock is not None:
        report = audit_dependencies(report, Path(args.path), args.dependency_lock)
    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=True))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(report), indent=2, ensure_ascii=True))
    else:
        for f in report.findings:
            print(f"{f.severity.name:8} {f.rule} {ascii(f.path)}:{f.line} {f.message}")
            print(f"         Fix: {f.remediation}")
        for error in report.errors:
            print(f"ERROR: {ascii(error)}")
        print(f"{report.to_dict()['status'].upper()} | files={report.files_scanned} | risk={report.risk_score}/100 | findings={len(report.findings)}")
    return report.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
