"""Separate sandbox CLIs; the static audit CLI remains unchanged.

``codeaudit-sandbox-plan`` only validates a policy and prints a plan.
``codeaudit-sandbox-run`` is the opt-in runner that executes a project's
tests inside an isolated Docker container and fails closed.
"""
import argparse
import json
from pathlib import Path

from .application.sandbox_plan import build_sandbox_plan
from .domain.sandbox import SandboxPolicy

EXIT_CODES = {"passed": 0, "failed": 1, "incomplete": 2}


def _add_policy_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--image", required=True, help="Approved image reference with explicit sha256 digest.")
    parser.add_argument("--cpu-millis", type=int, default=1000)
    parser.add_argument("--memory-mib", type=int, default=512)
    parser.add_argument("--pids", type=int, default=64)
    parser.add_argument("--timeout-seconds", type=int, default=60)


def _policy(parser: argparse.ArgumentParser, args: argparse.Namespace) -> SandboxPolicy:
    try:
        return SandboxPolicy(args.image, args.cpu_millis, args.memory_mib,
                             args.pids, args.timeout_seconds)
    except ValueError as exc:
        parser.error(str(exc))
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="codeaudit-sandbox-plan",
        description="Validate sandbox policy and print a plan. Never runs Docker or target code.",
        epilog="Exit 0 means valid plan only, not runtime verification or a passing audit.")
    _add_policy_arguments(parser)
    policy = _policy(parser, parser.parse_args(argv))
    print(json.dumps(build_sandbox_plan(policy), indent=2, ensure_ascii=True))
    return 0


def run_main(argv: list[str] | None = None) -> int:
    from .infrastructure.docker_runtime import RUNNERS, run_tests_in_sandbox

    parser = argparse.ArgumentParser(
        prog="codeaudit-sandbox-run",
        description="Run a project's tests in an isolated Docker container "
                    "(no network, read-only snapshot, resource limits).",
        epilog="Exit 0 tests passed, 1 tests failed, 2 incomplete (including missing Docker). "
               "A pass is not a security verdict: test results come from the code under review.")
    parser.add_argument("path", type=Path, help="Project directory whose Python files are copied.")
    parser.add_argument("--runner", choices=RUNNERS, default="unittest",
                        help="Fixed test command; pytest must already be in the approved image.")
    _add_policy_arguments(parser)
    args = parser.parse_args(argv)
    policy = _policy(parser, args)
    if not args.path.is_dir():
        parser.error("path must be an existing directory.")
    result = run_tests_in_sandbox(policy, args.path, args.runner)
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return EXIT_CODES[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
