"""Stopped-container lifecycle contract; no concrete mutating transport yet."""
import re
from typing import Protocol

from ..domain.sandbox import SandboxPolicy
from .docker_preflight import inspect_prerequisites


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


def prepare_stopped_probe(policy: SandboxPolicy, inspector, lifecycle: StoppedProbePort) -> dict:
    result = {"status": "incomplete", "creation_attempted": False,
              "cleanup_verified": False, "execution_performed": False,
              "runtime_verified": False, "quality_gate_passed": False}
    try:
        evidence = inspect_prerequisites(policy, inspector)
        result["creation_attempted"] = True
        identity = lifecycle.create(policy, evidence["image_id"])
    except Exception:
        # A timed-out create may have succeeded on the daemon. Do not claim cleanup.
        return result
    if not isinstance(identity, str) or re.fullmatch(r"[0-9a-f]{64}", identity) is None:
        return result
    stopped = False
    try:
        stopped = lifecycle.is_stopped(identity) is True
    except Exception:
        stopped = False
    finally:
        try:
            lifecycle.remove(identity)
            result["cleanup_verified"] = lifecycle.absent(identity) is True
        except Exception:
            result["cleanup_verified"] = False
    if stopped and result["cleanup_verified"]:
        result["status"] = "stopped-probe-cleaned"
    return result
