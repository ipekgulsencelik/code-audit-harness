"""Separate plan-only CLI; the static audit CLI remains unchanged."""
import argparse
import json

from .application.sandbox_plan import build_sandbox_plan
from .domain.sandbox import SandboxPolicy


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="codeaudit-sandbox-plan",
        description="Validate sandbox policy and print a plan. Never runs Docker or target code.",
        epilog="Exit 0 means valid plan only, not runtime verification or a passing audit.")
    parser.add_argument("--image", required=True, help="Approved image reference with explicit sha256 digest.")
    parser.add_argument("--cpu-millis", type=int, default=1000)
    parser.add_argument("--memory-mib", type=int, default=512)
    parser.add_argument("--pids", type=int, default=64)
    parser.add_argument("--timeout-seconds", type=int, default=60)
    args = parser.parse_args(argv)
    try:
        policy = SandboxPolicy(args.image, args.cpu_millis, args.memory_mib,
                               args.pids, args.timeout_seconds)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(build_sandbox_plan(policy), indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
