"""CI-only timeout and graceful termination acceptance for a fixed program."""
import json
from pathlib import Path
import sys
import tempfile

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_preflight import inspect_prerequisites
from codeaudit.infrastructure.docker_stopped_probe import _StoppedProbe
from codeaudit.infrastructure.docker_transport import (
    DockerTransportError, LocalDockerInspector, _decode, _invoke_local,
)
from scripts.timeout_probe_fixture import TIMEOUT_CODE
from scripts.verify_runtime_probe import ACKNOWLEDGEMENT, FIXTURE_IMAGE

WAIT_SECONDS = 3
STOP_GRACE_SECONDS = 2
TERMINATED_EXIT = 42


def owned_state(document: object, identity: str, name: str, image_id: str) -> dict:
    if not isinstance(document, list) or len(document) != 1 or not isinstance(document[0], dict):
        raise DockerTransportError("Invalid timeout probe evidence.")
    row = document[0]
    state = row.get("State")
    if (row.get("Id") != identity or row.get("Name") != "/" + name
            or row.get("Image") != image_id or not isinstance(state, dict)):
        raise DockerTransportError("Timeout probe identity unverified.")
    return state


def running(state: dict) -> bool:
    pid = state.get("Pid")
    return (state.get("Status") == "running" and state.get("Running") is True
            and type(pid) is int and pid > 0 and state.get("OOMKilled") is False
            and state.get("Error") == "")


def terminated(state: dict) -> bool:
    return (state.get("Status") == "exited" and state.get("Running") is False
            and type(state.get("Pid")) is int and state["Pid"] == 0
            and type(state.get("ExitCode")) is int and state["ExitCode"] == TERMINATED_EXIT
            and state.get("OOMKilled") is False and state.get("Error") == "")


class _TimeoutProbe(_StoppedProbe):
    _probe_code = TIMEOUT_CODE

    def state(self, identity: str) -> dict:
        self._require_owned(identity)
        if self._image_id is None:
            raise DockerTransportError("Timeout probe image identity unavailable.")
        return owned_state(_decode(_invoke_local(("container", "inspect", identity))),
                           identity, self._name, self._image_id)

    def start(self, identity: str) -> None:
        self._require_owned(identity)
        if self._policy != SandboxPolicy(FIXTURE_IMAGE, timeout_seconds=WAIT_SECONDS):
            raise DockerTransportError("Fixed timeout policy required.")
        if not self.is_stopped(identity):
            raise DockerTransportError("Timeout probe configuration unverified.")
        _invoke_local(("container", "start", identity))

    def wait_timed_out(self, identity: str) -> bool:
        self._require_owned(identity)
        try:
            _invoke_local(("container", "wait", identity), timeout=WAIT_SECONDS)
        except DockerTransportError as exc:
            if exc.category == "timeout":
                return True
            raise
        return False

    def terminate(self, identity: str) -> None:
        # Recheck actual ownership and running state immediately before stop.
        if not running(self.state(identity)):
            raise DockerTransportError("Owned running timeout probe required.")
        _invoke_local(("container", "stop", "--signal=SIGTERM",
                       "--time=" + str(STOP_GRACE_SECONDS), identity))

    def remove(self, container_id: str) -> None:
        # Never remove an unverified identity or a running container.
        state = self.state(container_id)
        if (state.get("Status") not in ("created", "exited")
                or state.get("Running") is not False
                or type(state.get("Pid")) is not int or state["Pid"] != 0):
            raise DockerTransportError("Inactive owned timeout probe required.")
        super().remove(container_id)


def _cleanup_probe(probe: _TimeoutProbe, identity: str, result: dict) -> None:
    try:
        probe.remove(identity)
        result["cleanup_verified"] = probe.absent(identity) is True
    except Exception:
        result["cleanup_verified"] = False
    if not result["cleanup_verified"]:
        result["failure_stage"] = "cleanup"


def run_timeout_probe() -> dict:
    policy = SandboxPolicy(FIXTURE_IMAGE, timeout_seconds=WAIT_SECONDS)
    result: dict = {"schema_version": 1, "status": "incomplete", "image_reference": FIXTURE_IMAGE,
                    "wait_seconds": WAIT_SECONDS, "stop_grace_seconds": STOP_GRACE_SECONDS,
                    "creation_attempted": False, "configuration_verified": False,
                    "execution_attempted": False, "wait_timed_out": False,
                    "running_after_timeout": False, "termination_attempted": False,
                    "termination_verified": False, "cleanup_verified": False,
                    "discard_worker_required": False, "runtime_verified": False,
                    "quality_gate_passed": False}
    with tempfile.TemporaryDirectory(prefix="codeaudit-timeout-", dir="/tmp") as directory:
        probe = _TimeoutProbe(Path(directory))
        identity: str | None = None
        stage = "preflight"
        try:
            preflight = inspect_prerequisites(policy, LocalDockerInspector())
            stage = "create"
            result["creation_attempted"] = True
            identity = probe.create(policy, preflight["image_id"])
            stage = "configuration"
            if not probe.is_stopped(identity):
                raise DockerTransportError("Timeout probe configuration unavailable.")
            result["configuration_verified"] = True
            stage = "execution"
            result["execution_attempted"] = True
            probe.start(identity)
            stage = "wait"
            result["wait_timed_out"] = probe.wait_timed_out(identity) is True
            if not result["wait_timed_out"]:
                raise DockerTransportError("Expected wait timeout not observed.")
            stage = "running-after-timeout"
            result["running_after_timeout"] = running(probe.state(identity))
            if not result["running_after_timeout"]:
                raise DockerTransportError("Running state after timeout unverified.")
            stage = "termination"
            result["termination_attempted"] = True
            probe.terminate(identity)
            result["termination_verified"] = terminated(probe.state(identity))
            if not result["termination_verified"]:
                raise DockerTransportError("Graceful termination unverified.")
        except Exception:
            result["failure_stage"] = stage
        finally:
            if identity is not None:
                _cleanup_probe(probe, identity, result)
    required = ("configuration_verified", "wait_timed_out", "running_after_timeout",
                "termination_verified", "cleanup_verified")
    if all(result[key] is True for key in required) and "failure_stage" not in result:
        result["status"] = "fixed-timeout-probe-cleaned"
    else:
        result["discard_worker_required"] = result["creation_attempted"]
    return result


def main() -> int:
    if sys.argv[1:] != [ACKNOWLEDGEMENT]:
        print("Explicit disposable worker acknowledgement required.", file=sys.stderr)
        return 2
    result = run_timeout_probe()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "fixed-timeout-probe-cleaned" else 2


if __name__ == "__main__":
    raise SystemExit(main())
