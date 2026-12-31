"""Stopped-container lifecycle contract with fixed failure-stage evidence."""
import re
from typing import Protocol

from ..domain.sandbox import SandboxPolicy
from .docker_preflight import inspect_prerequisites
from .docker_transport import DockerTransportError


class StoppedProbePort(Protocol):
    def create(self, policy: SandboxPolicy, image_id: str) -> str:
        """Create a stopped fixed-probe container with a fresh empty snapshot."""
        ...

    def is_stopped(self, container_id: str) -> bool:
        ...

    def remove(self, container_id: str) -> None:
        """Remove only the exact stopped container; never force removal."""
        ...

    def absent(self, container_id: str) -> bool:
        """Return true only on independently verified absence."""
        ...


def _failure(result: dict, stage: str, error: Exception | None = None) -> None:
    # Never retain exception text, argv, paths or daemon output.
    category = error.category if isinstance(error, DockerTransportError) else "unclassified"
    allowed = {"image-unavailable", "mount-rejected", "mount-source-missing",
               "mount-propagation-rejected", "mount-recursive-readonly-rejected", "unsupported-option",
               "permission-denied", "conflict", "api-incompatible",
               "resource-control-rejected", "invalid-configuration",
               "command-rejected", "timeout", "output-limit", "transport-failure",
               "isolation-shape", "isolation-resources", "isolation-privileges",
               "isolation-command", "isolation-lifecycle", "isolation-mounts"}
    result["failure_stage"] = stage
    result["failure_category"] = category if category in allowed else "unclassified"


def _cleanup_probe(result: dict, lifecycle: StoppedProbePort, identity: str) -> None:
    """Remove the known container and independently verify its absence."""
    try:
        lifecycle.remove(identity)
    except Exception as exc:
        _failure(result, "remove", exc)
    else:
        try:
            result["cleanup_verified"] = lifecycle.absent(identity) is True
            if not result["cleanup_verified"]:
                _failure(result, "absence")
        except Exception as exc:
            _failure(result, "absence", exc)


def prepare_stopped_probe(policy: SandboxPolicy, inspector, lifecycle: StoppedProbePort) -> dict:
    result = {"status": "incomplete", "creation_attempted": False,
              "cleanup_verified": False, "execution_performed": False,
              "runtime_verified": False, "quality_gate_passed": False}
    try:
        evidence = inspect_prerequisites(policy, inspector)
    except Exception as exc:
        _failure(result, "preflight", exc)
        return result
    result["creation_attempted"] = True
    try:
        identity = lifecycle.create(policy, evidence["image_id"])
    except Exception as exc:
        # A timed-out create may have succeeded on the daemon. Do not claim cleanup.
        _failure(result, "create", exc)
        return result
    if not isinstance(identity, str) or re.fullmatch(r"[0-9a-f]{64}", identity) is None:
        _failure(result, "container-identity")
        return result
    stopped = False
    try:
        stopped = lifecycle.is_stopped(identity) is True
        if not stopped:
            _failure(result, "stopped-state")
    except Exception as exc:
        _failure(result, "inspect", exc)
    finally:
        _cleanup_probe(result, lifecycle, identity)
    if stopped and result["cleanup_verified"]:
        result["status"] = "stopped-probe-cleaned"
    return result
