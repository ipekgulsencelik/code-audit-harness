"""Opt-in test execution in a disposable, isolated Docker container.

The runner fails closed: any missing prerequisite, unverifiable container
configuration, deadline, output overflow, OOM kill or cleanup failure makes
the result ``incomplete``. Target code never runs on the host, and there is
no fallback to host execution.
"""
from contextlib import suppress
import os
from pathlib import Path, PurePosixPath
import re
import tempfile
from typing import Protocol
import uuid

from ..domain.ports import EngineError
from ..domain.sandbox import SandboxPolicy
from .docker_plan import CONTAINER_NAME, TEST_COMMANDS, TMPFS, WORKSPACE, build_create_args
from .docker_preflight import inspect_prerequisites
from .docker_transport import (DockerOutputLimitError, DockerTimeoutError, DockerTransportError,
                               _decode, invoke)
from .snapshot import snapshot

CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
CONTROL_TIMEOUT = 30
CONTROL_OUTPUT = 1_048_576
MAX_TEST_OUTPUT = 1_048_576
RUNNERS = tuple(TEST_COMMANDS)
LIMITATIONS = (
    "Test results come from code under review and can be forged; the exit code is not proof.",
    "Container configuration was checked as reported by the daemon, not attested by the kernel.",
    "Containers share the host kernel; hostile workloads still need a disposable VM.",
    "Only Python files are copied and no dependencies are installed in the container.",
)


class ContainerPort(Protocol):
    """Mutating Docker operations used by the runner."""

    def create(self, args: tuple[str, ...]) -> str: ...
    def inspect(self, ref: str) -> dict: ...
    def start_attached(self, container_id: str, timeout: int, limit: int) -> bytes: ...
    def remove(self, ref: str) -> None: ...
    def absent(self, name: str) -> bool: ...


def _ref_ok(ref: object) -> bool:
    return isinstance(ref, str) and (CONTAINER_ID.fullmatch(ref) is not None
                                     or CONTAINER_NAME.fullmatch(ref) is not None)


class LocalDockerContainers:
    """Allowlisted container commands over the bounded local transport."""

    def create(self, args: tuple[str, ...]) -> str:
        if args[:2] != ("create", "--name") or CONTAINER_NAME.fullmatch(args[2]) is None:
            raise DockerTransportError("Unsupported Docker create command.")
        code, output = invoke(args, CONTROL_TIMEOUT, CONTROL_OUTPUT)
        if code != 0:
            raise DockerTransportError("Docker create failed.")
        return output.decode("ascii", "replace").strip()

    def inspect(self, ref: str) -> dict:
        if not _ref_ok(ref):
            raise DockerTransportError("Unsupported container reference.")
        code, output = invoke(("container", "inspect", ref), CONTROL_TIMEOUT, CONTROL_OUTPUT)
        if code != 0:
            raise DockerTransportError("Docker inspect failed.")
        document = _decode(output)
        if not isinstance(document, list) or len(document) != 1 or not isinstance(document[0], dict):
            raise DockerTransportError("Invalid container evidence.")
        return document[0]

    def start_attached(self, container_id: str, timeout: int, limit: int) -> bytes:
        if CONTAINER_ID.fullmatch(container_id) is None:
            raise DockerTransportError("Unsupported container reference.")
        # The CLI exit code mirrors the container's; the caller reads the
        # authoritative state from inspect instead.
        _, output = invoke(("start", "--attach", container_id), timeout, limit, merge_stderr=True)
        return output

    def remove(self, ref: str) -> None:
        if not _ref_ok(ref):
            raise DockerTransportError("Unsupported container reference.")
        invoke(("rm", "--force", ref), CONTROL_TIMEOUT, CONTROL_OUTPUT)

    def absent(self, name: str) -> bool:
        if CONTAINER_NAME.fullmatch(name) is None:
            raise DockerTransportError("Unsupported container name.")
        code, output = invoke(("ps", "--all", "--quiet", "--no-trunc", "--filter", f"name=^{name}$"),
                              CONTROL_TIMEOUT, CONTROL_OUTPUT)
        return code == 0 and output.strip() == b""


def _expect(condition: bool, control: str) -> None:
    if not condition:
        raise ValueError(f"Container control not verified: {control}.")


def verify_container_config(container: dict, policy: SandboxPolicy, image_id: str,
                            name: str, source: str) -> None:
    """Check the created container's reported configuration before start."""
    host = container.get("HostConfig")
    config = container.get("Config")
    _expect(isinstance(host, dict) and isinstance(config, dict), "inspect shape")
    _expect(container.get("Image") == image_id, "image")
    _expect(container.get("Name") == "/" + name, "name")
    _expect(host.get("NetworkMode") == "none", "network")
    _expect(host.get("ReadonlyRootfs") is True, "read-only root")
    _expect(host.get("Privileged") is False, "privileged")
    _expect(host.get("CapDrop") in (["ALL"], ["all"]) and not host.get("CapAdd"), "capabilities")
    security = host.get("SecurityOpt") or []
    _expect(any(opt in ("no-new-privileges=true", "no-new-privileges") for opt in security)
            and not any("unconfined" in opt for opt in security), "security options")
    memory = policy.memory_mib * 1024 * 1024
    _expect(host.get("Memory") == memory and host.get("MemorySwap") == memory, "memory")
    _expect(host.get("NanoCpus") == policy.cpu_millis * 1_000_000, "cpu")
    _expect(host.get("PidsLimit") == policy.pids, "pids")
    _expect(host.get("IpcMode") == "private" and not host.get("PidMode")
            and not host.get("UTSMode") and not host.get("UsernsMode"), "namespaces")
    _expect(not host.get("Binds") and not host.get("Devices") and not host.get("VolumesFrom")
            and not host.get("PortBindings") and host.get("PublishAllPorts") is False, "host access")
    _expect((host.get("RestartPolicy") or {}).get("Name") in ("no", ""), "restart policy")
    _expect(host.get("Tmpfs") == {"/tmp": TMPFS}, "tmpfs")
    _expect(config.get("User") == "65532:65532", "user")
    mounts = container.get("Mounts")
    _expect(isinstance(mounts, list) and len(mounts) == 1, "single mount")
    mount = mounts[0]
    _expect(isinstance(mount, dict) and mount.get("Type") == "bind"
            and mount.get("Destination") == WORKSPACE and mount.get("RW") is False
            and mount.get("Source") == source, "read-only workspace mount")


def _prepare_workspace(root: Path, destination: Path) -> int:
    """Copy Python files strictly; any unreadable entry aborts the run."""
    files = snapshot(root.resolve(), destination)
    for directory, subdirs, names in os.walk(destination):
        os.chmod(directory, 0o755)
        for item in names:
            os.chmod(os.path.join(directory, item), 0o644)
    return len(files)


def _summarise(output: bytes, runner: str) -> int | None:
    """Read the test count from untrusted output; counts are bounded to 9 digits."""
    text = output.decode("utf-8", "replace")
    if runner == "unittest":
        found = re.findall(r"^Ran ([0-9]{1,9}) tests? in ", text, re.MULTILINE)
        return int(found[-1]) if found else None
    found = re.findall(r"(?<![0-9])([0-9]{1,9}) (?:passed|failed|error|errors)\b", text)
    return sum(int(x) for x in found) if found else None


def _new_result(policy: SandboxPolicy, runner: str) -> dict:
    return {
        "schema_version": 1, "status": "incomplete", "reason": None,
        "runtime": "docker-linux", "image": policy.image, "image_id": None,
        "runner": runner, "files": 0,
        "container_config_verified": False, "execution_performed": False,
        "timed_out": False, "oom_killed": None, "exit_code": None,
        "tests_ran": None, "output_bytes": 0, "output_truncated": False,
        "cleanup_verified": False, "raw_output_retained": False,
        "runtime_verified": False, "quality_gate_passed": False,
        "limitations": list(LIMITATIONS),
    }


def _execute(result: dict, policy: SandboxPolicy, runner: str, image_id: str,
             source: Path, name: str, containers: ContainerPort) -> None:
    args = build_create_args(policy, PurePosixPath(str(source)), name,
                             image=image_id, command=TEST_COMMANDS[runner])
    try:
        container_id = containers.create(args)
    except DockerTransportError:
        result["reason"] = "Container creation failed or was ambiguous."
        return
    if not isinstance(container_id, str) or CONTAINER_ID.fullmatch(container_id) is None:
        result["reason"] = "Docker returned an invalid container ID."
        return
    try:
        verify_container_config(containers.inspect(container_id), policy, image_id, name, str(source))
    except (DockerTransportError, ValueError) as exc:
        result["reason"] = str(exc)
        return
    result["container_config_verified"] = True
    result["execution_performed"] = True
    try:
        output = containers.start_attached(container_id, policy.timeout_seconds, MAX_TEST_OUTPUT)
    except DockerTimeoutError:
        result["timed_out"] = True
        result["reason"] = f"Tests exceeded the {policy.timeout_seconds}s deadline."
        return
    except DockerOutputLimitError:
        result["output_truncated"] = True
        result["output_bytes"] = MAX_TEST_OUTPUT
        result["reason"] = "Test output exceeded the 1 MiB limit."
        return
    except DockerTransportError:
        result["reason"] = "Container start failed."
        return
    result["output_bytes"] = len(output)
    result["tests_ran"] = _summarise(output, runner)
    try:
        state = containers.inspect(container_id).get("State")
    except DockerTransportError:
        result["reason"] = "Container exit state unavailable."
        return
    if not isinstance(state, dict) or state.get("Status") != "exited" or type(state.get("ExitCode")) is not int:
        result["reason"] = "Container did not reach a verified exited state."
        return
    result["exit_code"] = state["ExitCode"]
    result["oom_killed"] = state.get("OOMKilled") is True
    if result["oom_killed"]:
        result["reason"] = "Container was killed for exceeding its memory limit."
    elif result["exit_code"] == 5 or result["tests_ran"] == 0:
        result["reason"] = "No tests ran."
    elif result["exit_code"] not in (0, 1):
        result["reason"] = f"Test runner exited abnormally ({result['exit_code']})."
    elif not result["tests_ran"]:
        result["reason"] = "Test count could not be read from the runner output."
    else:
        result["status"] = "passed" if result["exit_code"] == 0 else "failed"


def _cleanup(containers: ContainerPort, name: str) -> bool:
    with suppress(Exception):
        containers.remove(name)
    try:
        return containers.absent(name) is True
    except Exception:
        return False


def run_tests_in_sandbox(policy: SandboxPolicy, root: Path, runner: str = "unittest",
                         inspector=None, containers: ContainerPort | None = None) -> dict:
    """Run the fixed test command for ``root`` in an isolated container."""
    if runner not in TEST_COMMANDS:
        raise ValueError(f"runner must be one of: {', '.join(RUNNERS)}.")
    result = _new_result(policy, runner)
    if inspector is None:
        from .docker_transport import LocalDockerInspector
        inspector = LocalDockerInspector()
    containers = containers or LocalDockerContainers()
    try:
        evidence = inspect_prerequisites(policy, inspector)
    except DockerTransportError as exc:
        result["reason"] = f"Docker prerequisites unavailable: {exc}"
        return result
    result["image_id"] = evidence["image_id"]
    with tempfile.TemporaryDirectory(prefix="codeaudit-sandbox-") as temp:
        source = Path(temp) / "workspace"
        source.mkdir()
        try:
            result["files"] = _prepare_workspace(root, source)
        except (EngineError, OSError) as exc:
            result["reason"] = f"Snapshot failed: {exc}"
            return result
        name = "codeaudit-" + uuid.uuid4().hex
        try:
            _execute(result, policy, runner, evidence["image_id"], source, name, containers)
        except Exception as exc:  # fail closed: never escape as a crash or exit 1
            result["status"] = "incomplete"
            result["reason"] = f"Sandbox run failed unexpectedly ({type(exc).__name__})."
        finally:
            result["cleanup_verified"] = _cleanup(containers, name)
    if not result["cleanup_verified"]:
        result["status"] = "incomplete"
        result["reason"] = (result["reason"] or "") + " Container cleanup was not verified;" \
            " discard this worker before reuse."
        result["reason"] = result["reason"].strip()
    return result
