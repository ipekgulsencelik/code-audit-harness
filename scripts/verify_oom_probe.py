"""CI-only OOM acceptance with fixed image, command and reduced memory limit."""
import json
from pathlib import Path
import sys
import tempfile
import time

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_preflight import inspect_prerequisites
from codeaudit.infrastructure.docker_stopped_probe import _StoppedProbe
from codeaudit.infrastructure.docker_transport import (
    DockerTransportError, LocalDockerInspector, _decode, _invoke_local,
)
from scripts.oom_probe_fixture import OOM_CODE
from scripts.verify_runtime_probe import ACKNOWLEDGEMENT, FIXTURE_IMAGE

MEMORY_MIB = 128


def _matches_fixture(row: dict, identity: str, name: str, image_id: str) -> bool:
    return (row.get("Id") == identity and row.get("Name") == "/" + name
            and row.get("Image") == image_id)


def _has_expected_exit(state: dict) -> bool:
    return (state.get("Status") == "exited" and state.get("Running") is False
            and type(state.get("Pid")) is int and state["Pid"] == 0
            and type(state.get("ExitCode")) is int and state["ExitCode"] == 137
            and state.get("Error") == "")


def _exit_observation(document: object, identity: str, name: str, image_id: str) -> str:
    """A nonzero exit alone cannot establish a kernel OOM kill."""
    if not isinstance(document, list) or len(document) != 1 or not isinstance(document[0], dict):
        return "invalid-document"
    row = document[0]
    state = row.get("State")
    if not (_matches_fixture(row, identity, name, image_id)
            and isinstance(state, dict) and _has_expected_exit(state)):
        return "invalid-exit-or-identity"
    if state.get("OOMKilled") is False:
        return "oom-flag-false"
    return "verified" if state.get("OOMKilled") is True else "invalid-oom-flag"


def validate_oom_exit(document: object, identity: str, name: str, image_id: str) -> bool:
    """Require positive OOM evidence from the exact fixture."""
    return _exit_observation(document, identity, name, image_id) == "verified"


class _OOMProbe(_StoppedProbe):
    """Internal fixed fixture. No arbitrary command or target input."""
    _probe_code = OOM_CODE
    inspections = 0
    observation = "not-inspected"

    def execute(self, identity: str) -> bool:
        self._require_owned(identity)
        if self._policy != SandboxPolicy(FIXTURE_IMAGE, memory_mib=MEMORY_MIB):
            raise DockerTransportError("Fixed OOM probe policy required.")
        if not self.is_stopped(identity):
            raise DockerTransportError("OOM probe configuration unverified.")
        _invoke_local(("container", "start", identity))
        # Docker wait prints the workload exit code; the CLI itself must
        # succeed under the existing transport deadline and output cap.
        return _invoke_local(("container", "wait", identity)) == b"137\n"

    def oom_exited(self, identity: str) -> bool:
        self._require_owned(identity)
        if self._image_id is None:
            return False
        # Allow only a late flag on an otherwise exact, terminal exit.
        # Never restart the fixture or reinterpret a transport failure.
        # Two seconds of scheduled backoff, independent of inspect timeouts.
        for delay in (0.0, 0.1, 0.3, 0.6, 1.0):
            if delay:
                time.sleep(delay)
            self._require_owned(identity)
            self.inspections += 1
            self.observation = "inspection-error"
            command = ("container", "inspect", identity)
            document = _decode(_invoke_local(command, timeout=2) if delay else _invoke_local(command))
            self.observation = _exit_observation(document, identity, self._name, self._image_id)
            if self.observation != "oom-flag-false":
                return self.observation == "verified"
        return False


def _remove_and_verify(probe: _OOMProbe, identity: str) -> bool:
    try:
        probe.remove(identity)
        return probe.absent(identity) is True
    except Exception:
        return False


def _probe_passed(result: dict) -> bool:
    return (result["configuration_verified"] and result["wait_exit_137"]
            and result["oom_exit_verified"] and result["cleanup_verified"]
            and "failure_stage" not in result)


def run_oom_probe() -> dict:
    policy = SandboxPolicy(FIXTURE_IMAGE, memory_mib=MEMORY_MIB)
    result: dict = {"schema_version": 1, "status": "incomplete", "memory_mib": MEMORY_MIB,
                    "image_reference": FIXTURE_IMAGE, "creation_attempted": False,
                    "configuration_verified": False, "execution_attempted": False,
                    "wait_exit_137": False, "oom_exit_verified": False,
                    "cleanup_verified": False, "discard_worker_required": False,
                    "runtime_verified": False, "quality_gate_passed": False}
    with tempfile.TemporaryDirectory(prefix="codeaudit-oom-", dir="/tmp") as directory:
        probe = _OOMProbe(Path(directory))
        identity: str | None = None
        stage = "preflight"
        try:
            preflight = inspect_prerequisites(policy, LocalDockerInspector())
            stage = "create"
            result["creation_attempted"] = True
            identity = probe.create(policy, preflight["image_id"])
            stage = "configuration"
            if not probe.is_stopped(identity):
                raise DockerTransportError("OOM probe configuration unavailable.")
            result["configuration_verified"] = True
            stage = "execution"
            result["execution_attempted"] = True
            result["wait_exit_137"] = probe.execute(identity) is True
            stage = "oom-exit"
            if result["wait_exit_137"]:
                result["oom_exit_verified"] = probe.oom_exited(identity) is True
            if not (result["wait_exit_137"] and result["oom_exit_verified"]):
                result["failure_stage"] = stage
        except Exception:
            result["failure_stage"] = stage
        finally:
            result["exit_inspections"] = probe.inspections
            result["exit_observation"] = probe.observation
            if identity is not None:
                result["cleanup_verified"] = _remove_and_verify(probe, identity)
                if not result["cleanup_verified"]:
                    result["failure_stage"] = "cleanup"
    if _probe_passed(result):
        result["status"] = "fixed-oom-probe-cleaned"
    else:
        result["discard_worker_required"] = result["creation_attempted"]
    return result


def main() -> int:
    if sys.argv[1:] != [ACKNOWLEDGEMENT]:
        print("Explicit disposable worker acknowledgement required.", file=sys.stderr)
        return 2
    result = run_oom_probe()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "fixed-oom-probe-cleaned" else 2


if __name__ == "__main__":
    raise SystemExit(main())
