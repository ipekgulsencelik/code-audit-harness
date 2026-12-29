"""CI-only evidence check for a never-started trusted synthetic probe."""
import json
from pathlib import Path
import sys

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_preflight import inspect_prerequisites
from codeaudit.infrastructure.docker_stopped_probe import probe_stopped_container
from codeaudit.infrastructure.docker_transport import DockerTransportError, LocalDockerInspector

REQUIRED = {"status": "stopped-probe-cleaned", "creation_attempted": True,
            "cleanup_verified": True, "configuration_verified": True,
            "execution_performed": False,
            "runtime_verified": False, "quality_gate_passed": False,
            "discard_worker_required": False}


def validate_result(result: dict) -> bool:
    """Exact evidence, not truthy coercion, and never an execution PASS."""
    if not isinstance(result, dict) or set(result) != set(REQUIRED):
        return False
    return all(type(result[key]) is type(value) and result[key] == value
               for key, value in REQUIRED.items())


def main() -> int:
    # The CI job explicitly approves only a GitHub-hosted disposable worker
    # and a protected, fixed test fixture reference. No audited input is used.
    if sys.argv[1:] != ["--trusted-disposable-worker"]:
        print("Explicit disposable worker acknowledgement required.", file=sys.stderr)
        return 2
    try:
        with Path("config/stopped-probe-image.txt").open("r", encoding="ascii") as stream:
            reference = stream.read(256).strip()
            if stream.read(1):
                raise ValueError("Oversized fixture reference.")
        policy = SandboxPolicy(reference)
        prerequisites = inspect_prerequisites(policy, LocalDockerInspector())
        result = probe_stopped_container(policy, trusted_disposable_worker=True)
    except (OSError, ValueError, DockerTransportError) as exc:
        # The adapter emits fixed diagnostic messages, not raw daemon output.
        print("Stopped-probe prerequisites or lifecycle unavailable.", file=sys.stderr)
        if isinstance(exc, DockerTransportError):
            print(str(exc), file=sys.stderr)
        return 2
    validated = validate_result(result)
    print(json.dumps({"schema_version": 2, "image_reference": policy.image,
                      "prerequisites": prerequisites, "probe": result,
                      "stopped_lifecycle_verified": validated}, indent=2, sort_keys=True))
    return 0 if validated else 2


if __name__ == "__main__":
    raise SystemExit(main())
