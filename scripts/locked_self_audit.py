"""Check only this trusted checkout in the CI venv with locked optional packages."""
from pathlib import Path
import sys

from codeaudit.bootstrap import default_audit_service
from codeaudit.cli import main


if __name__ == "__main__":
    if (not sys.flags.isolated or sys.prefix == sys.base_prefix
            or Path.cwd() != Path(__file__).resolve().parents[1]):
        raise SystemExit("Run from the repository root with the isolated verification venv.")
    raise SystemExit(main([
        ".", "--require-tests", "--design-checks", "--graph-policy", "config/self-architecture.json",
        "--engine", "ruff", "--engine", "bandit", "--engine", "mypy",
        "--fail-on", "high", "--html-report", sys.argv[1], "--format", "sarif",
    ], service=default_audit_service(locked_self_audit=True)))
