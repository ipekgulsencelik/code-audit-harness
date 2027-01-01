"""CLI composition and argument parsing; auditing is an application use case."""
import argparse
from dataclasses import replace
import os
import sqlite3
import sys
from tempfile import NamedTemporaryFile
from pathlib import Path

from .application.audit import AuditRequest, AuditService, InvalidAuditRequest
from .bootstrap import default_audit_service
from .domain.models import Report, Severity
from .infrastructure.history import record
from .presentation.mutation_summary import MutationSummary, parse_summary
from .presentation.html_report import render_html
from .presentation.formatters import FORMATTERS, render_report


def _publish(report: Report, format_name: str, error: str | None = None) -> int:
    """Emit one verdict after the requested output operations have finished."""
    if error:
        report = replace(report, errors=(*report.errors, error))
    print(render_report(report, format_name))
    return report.exit_code


def _publish_with_sidecars(report: Report, request: AuditRequest, args: argparse.Namespace,
                           mutations: MutationSummary | None) -> int:
    """Save requested sidecars in order, then publish exactly one final verdict."""
    directory = os.environ.get("CODEAUDIT_HTML_DIR")
    if args.history_dir is not None:
        try:
            history = record(args.history_dir, request, report)
            with NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.history_dir,
                                    prefix="dashboard-", suffix=".html", delete=False) as page:
                page.write(render_html(report, history=history, mutations=mutations))
            print(f"Audit dashboard: {ascii(page.name)}", file=sys.stderr)
        except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
            print(f"Cannot save history: {ascii(str(exc))}", file=sys.stderr)
            return _publish(report, args.format, "Cannot save history")
    if args.html_report is not None or directory:
        try:
            document = render_html(report, mutations=mutations)
            if args.html_report is not None:
                with args.html_report.open("x", encoding="utf-8") as output:
                    output.write(document)
            else:
                with NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory,
                                        prefix="codeaudit-", suffix=".html", delete=False) as auto:
                    auto.write(document)
                    saved = auto.name
                print(f"HTML report: {ascii(saved)}", file=sys.stderr)
        except (OSError, ValueError) as exc:
            print(f"Cannot save HTML report: {ascii(str(exc))}", file=sys.stderr)
            return _publish(report, args.format, "Cannot save HTML report")
    return _publish(report, args.format)


def main(argv: list[str] | None = None, *, service: AuditService | None = None) -> int:
    """Parse ``argv``, run the audit, print the report and return the exit code."""
    if service is None:
        service = default_audit_service()
    parser = argparse.ArgumentParser(
        prog="codeaudit",
        description="Static Python audit. Target code is never imported or executed.",
        epilog="Exit codes: 0 PASS, 1 FAIL (blocking finding), 2 INCOMPLETE or invalid options. "
               "See docs/usage.md for details.")
    parser.add_argument("path", nargs="?", default=".",
                        help="Directory to audit; the repository root in Git mode (default: .).")
    parser.add_argument("--fail-on", choices=[s.name.lower() for s in Severity], default="high",
                        help="Lowest severity that fails the run (default: high).")
    parser.add_argument("--require-tests", action="store_true", help="Require a conventionally named test file (not execution).")
    parser.add_argument("--format", choices=list(FORMATTERS), default="text",
                        help="Report format (default: text).")
    parser.add_argument("--html-report", type=Path, metavar="FILE",
                        help="Also create an offline HTML report. Never overwrite an existing file.")
    parser.add_argument("--git-base", help="Compare committed HEAD with this base commit/ref; ignores working tree.")
    parser.add_argument("--git-trust-owner", action="store_true",
                        help="Git mode: accept a trusted checkout owned by another user (container CI).")
    parser.add_argument("--allow-no-python-changes", action="store_true",
                        help="Git mode: PASS when the diff verifiably changes no Python file.")
    parser.add_argument("--engine", choices=service.engine_names, action="append", default=[],
                        help="Opt in to an installed static engine; repeat to select several.")
    parser.add_argument("--dependency-lock", help="Explicit online PyPI advisory lookup of a pinned inventory, relative to PATH.")
    parser.add_argument("--design-checks", action="store_true", help="Opt in to architecture and test-quality heuristics.")
    parser.add_argument("--graph-policy", type=Path, help="Explicit trusted JSON architecture policy; directory mode only.")
    parser.add_argument("--graph-policy-sha256", help="Expected lowercase SHA-256 of the trusted graph policy's exact bytes.")
    parser.add_argument("--history-dir", type=Path, metavar="DIR",
                        help="Save local history and an offline dashboard outside the target.")
    parser.add_argument("--mutation-summary", type=Path, metavar="FILE",
                        help="Include a CodeAudit mutation summary in HTML output.")
    args = parser.parse_args(argv)
    mutations = None
    if args.mutation_summary is not None:
        if not (args.html_report or args.history_dir or os.environ.get("CODEAUDIT_HTML_DIR")):
            parser.error("--mutation-summary requires an HTML output")
        try:
            with args.mutation_summary.open("rb") as stream:
                mutations = parse_summary(stream.read(4097))
        except (OSError, ValueError, RecursionError):
            parser.error("Cannot load mutation summary")
    request = AuditRequest(root=Path(args.path), severity=Severity[args.fail_on.upper()],
                           require_tests=args.require_tests, git_base=args.git_base,
                           engines=tuple(args.engine), dependency_lock=args.dependency_lock,
                           design_checks=args.design_checks, graph_policy=args.graph_policy,
                           git_trust_owner=args.git_trust_owner,
                           allow_no_python_changes=args.allow_no_python_changes,
                           graph_policy_sha256=args.graph_policy_sha256)
    try:
        report = service.execute(request)
    except InvalidAuditRequest as exc:
        parser.error(str(exc))
    return _publish_with_sidecars(report, request, args, mutations)


if __name__ == "__main__":
    raise SystemExit(main())
