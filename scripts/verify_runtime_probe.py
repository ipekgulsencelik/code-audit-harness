"""CI-only fixed trusted runtime probe. No caller-supplied program or target."""
import json
import os
import stat
from pathlib import Path
import re
import sys
import tempfile

from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.docker_preflight import inspect_prerequisites
from codeaudit.infrastructure.docker_stopped_probe import _StoppedProbe
from codeaudit.infrastructure.docker_transport import DockerTransportError, LocalDockerInspector, _decode, _invoke_local
from scripts.runtime_probe_fixture import PROBE_CODE

FIXTURE_IMAGE = "docker.io/library/python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64"
ACKNOWLEDGEMENT = "--trusted-disposable-worker"
CAPABILITIES = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
WRITE_OUTCOMES = ("read-only", "permission-denied", "already-exists", "other-error",
                  "unexpected-write", "fixture-permissions", "fixture-mount")


def filesystem_diagnostics(evidence: object) -> dict[str, str | bool]:
    """Expose only allowlisted outcomes, never paths or exception text."""
    if not isinstance(evidence, dict):
        return {}
    details: dict[str, str | bool] = {}
    for key in ("root_write", "workspace_write"):
        value = evidence.get(key)
        details[key] = value if isinstance(value, str) and value in WRITE_OUTCOMES else "invalid-evidence"
    details["tmp_round_trip"] = evidence.get("tmp_round_trip") is True
    return details


def network_diagnostics(evidence: object) -> dict[str, str | bool]:
    """Only fixed, typed outcome categories are published."""
    if not isinstance(evidence, dict):
        return {}
    row = evidence.get("network_behavior")
    if not isinstance(row, dict) or set(row) != {"loopback_round_trip", "external_ipv4_route"}:
        return {}
    route = row["external_ipv4_route"]
    allowed = ("network-unreachable", "unexpected-route", "interface-mismatch", "other-error")
    return {"loopback_round_trip": row["loopback_round_trip"] is True,
            "external_ipv4_route": route if isinstance(route, str) and route in allowed else "invalid-evidence"}


def resource_diagnostics(evidence: object) -> dict[str, int | bool]:
    """Retain only bounded numeric and exact boolean evidence."""
    if not isinstance(evidence, dict):
        return {}
    cpu, pid = evidence.get("cpu_behavior"), evidence.get("pid_behavior")
    if not isinstance(cpu, dict) or not isinstance(pid, dict):
        return {}
    if (set(cpu) != {"workers_completed", "throttle_delta", "bounded_completion"}
            or set(pid) != {"baseline", "peak", "event_delta", "recovered", "creation_rejected"}):
        return {}
    return _resource_values(cpu, pid)


def _resource_values(cpu: dict, pid: dict) -> dict[str, int | bool]:
    details: dict[str, int | bool] = {}
    for row, bounds in ((cpu, {"workers_completed": 2, "throttle_delta": 1000}),
                        (pid, {"baseline": 64, "peak": 65, "event_delta": 1000})):
        for key, upper in bounds.items():
            value = row[key]
            if type(value) is not int or not 0 <= value <= upper:
                return {}
            details[key] = value
    for row, keys in ((cpu, ("bounded_completion",)),
                      (pid, ("recovered", "creation_rejected"))):
        for key in keys:
            if type(row[key]) is not bool:
                return {}
            details[key] = row[key]
    return details


def _integer(value: object, expected: int) -> bool:
    return type(value) is int and value == expected


def _mount_options(options: object, required: set[str]) -> bool:
    conflicting = "rw" if "ro" in required else "ro"
    return (isinstance(options, list) and all(isinstance(item, str) for item in options)
            and required.issubset(options) and conflicting not in options)


def _mount(value: object, required: set[str], *, filesystem: str | None = None) -> bool:
    if not isinstance(value, dict) or set(value) != {"options", "type"}:
        return False
    return (_mount_options(value["options"], required)
            and isinstance(value["type"], str) and bool(value["type"])
            and (filesystem is None or value["type"] == filesystem))


def _cpu_limit(cpu: object, policy: SandboxPolicy) -> bool:
    match = re.fullmatch(r"([0-9]{1,12}) ([0-9]{1,12})", cpu) if isinstance(cpu, str) else None
    return match is not None and int(match[2]) > 0 and int(match[1]) * 1000 == int(match[2]) * policy.cpu_millis


def _empty_capabilities(caps: object) -> bool:
    return (isinstance(caps, dict) and set(caps) == set(CAPABILITIES)
            and all(_integer(caps[key], 0) for key in CAPABILITIES))


def _privileges(evidence: dict) -> bool:
    groups = evidence["groups"]
    return (all(_integer(evidence[key], 65532) for key in ("uid", "euid", "gid", "egid"))
            and isinstance(groups, list) and all(_integer(group, 65532) for group in groups)
            and _integer(evidence["no_new_privileges"], 1) and _integer(evidence["seccomp"], 2)
            and _empty_capabilities(evidence["capabilities"]))


def _filesystem_mounts(evidence: dict) -> bool:
    mounts = evidence["mounts"]
    if not isinstance(mounts, dict) or set(mounts) != {"/", "/workspace", "/tmp", "/dev/shm"}:
        return False
    return (_mount(mounts["/"], {"ro"}) and _mount(mounts["/workspace"], {"ro"})
            and _mount(mounts["/tmp"], {"rw", "nosuid", "nodev", "noexec"}, filesystem="tmpfs")
            and _mount(mounts["/dev/shm"], {"rw"}, filesystem="tmpfs")
            and _integer(evidence["tmp_bytes"], 64 * 1024 * 1024)
            and _integer(evidence["shm_bytes"], 16 * 1024 * 1024))


def _pid_behavior(limit_ok: bool, resources: dict[str, int | bool], pids: int) -> bool:
    return (limit_ok
            and 0 < int(resources.get("baseline", 0)) < pids
            and resources.get("peak") == pids
            and resources.get("event_delta") == 1
            and resources.get("creation_rejected") is True
            and resources.get("recovered") is True)


def _cpu_behavior(limit_ok: bool, resources: dict[str, int | bool]) -> bool:
    return (limit_ok and resources.get("workers_completed") == 2
            and resources.get("bounded_completion") is True
            and int(resources.get("throttle_delta", 0)) > 0)


def validate_controls(evidence: object, policy: SandboxPolicy) -> dict[str, bool]:
    """Check exact numeric kernel evidence; no truthiness or default fallback."""
    if not isinstance(evidence, dict):
        return {}
    expected = {"uid", "euid", "gid", "egid", "groups", "no_new_privileges", "seccomp",
                "capabilities", "interfaces", "cgroup", "cpu_max", "memory_max",
                "swap_max", "pids_max", "mounts", "tmp_bytes", "shm_bytes",
                "root_write", "workspace_write", "tmp_round_trip", "network_behavior",
                "cpu_behavior", "pid_behavior"}
    if set(evidence) != expected:
        return {}
    cpu_ok = _cpu_limit(evidence["cpu_max"], policy)
    pids_ok = evidence["pids_max"] == str(policy.pids)
    network = network_diagnostics(evidence)
    resources = resource_diagnostics(evidence)
    return {"privileges": _privileges(evidence), "network_interfaces": evidence["interfaces"] == ["lo"],
            "network_behavior": (evidence["interfaces"] == ["lo"]
                                 and network.get("loopback_round_trip") is True
                                 and network.get("external_ipv4_route") == "network-unreachable"),
            "cgroup_namespace": evidence["cgroup"] == "0::/",
            "cpu_limit": cpu_ok,
            "cpu_behavior": _cpu_behavior(cpu_ok, resources),
            "pid_behavior": _pid_behavior(pids_ok, resources, policy.pids),
            "memory_limit": evidence["memory_max"] == str(policy.memory_mib * 1024 * 1024),
            "swap_limit": evidence["swap_max"] == "0", "pids_limit": pids_ok,
            "filesystem_mounts": _filesystem_mounts(evidence),
            "filesystem_behavior": (evidence["root_write"] == "read-only"
                                    and evidence["workspace_write"] == "read-only"
                                    and evidence["tmp_round_trip"] is True)}


def _clean_exit_state(state: object) -> bool:
    return (isinstance(state, dict)
            and state.get("Status") == "exited" and state.get("Running") is False
            and _integer(state.get("Pid"), 0) and _integer(state.get("ExitCode"), 0)
            and state.get("OOMKilled") is False and state.get("Error") == "")


class _RuntimeProbe(_StoppedProbe):
    """Internal fixed-program specialization; never accepts command input."""
    _probe_code = PROBE_CODE

    def __init__(self, directory: Path):
        if sys.platform == "linux":
            parent = directory.lstat()
            if (not stat.S_ISDIR(parent.st_mode) or stat.S_IMODE(parent.st_mode) != 0o700
                    or parent.st_uid != os.getuid()):
                raise DockerTransportError("Private synthetic fixture parent required.")
        super().__init__(directory)
        # The parent is the private TemporaryDirectory; this empty synthetic
        # child must permit DAC writes to test the read-only mount itself.
        # Never apply this mode to a target snapshot or shared host directory.
        self._snapshot.chmod(0o1733)

    def execute(self, identity: str) -> bytes:
        self._require_owned(identity)
        if not self.is_stopped(identity):
            raise DockerTransportError("Runtime probe is not verified stopped.")
        return _invoke_local(("container", "start", "--attach", identity))

    def exited_cleanly(self, identity: str) -> bool:
        self._require_owned(identity)
        rows = _decode(_invoke_local(("container", "inspect", identity)))
        if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
            return False
        row = rows[0]
        return (row.get("Id") == identity and row.get("Name") == "/" + self._name
                and row.get("Image") == self._image_id and _clean_exit_state(row.get("State")))


def run_probe() -> dict:
    # No external policy/command/target input. This image is a test fixture only.
    policy = SandboxPolicy(FIXTURE_IMAGE)
    result: dict = {"schema_version": 4, "status": "incomplete", "image_reference": FIXTURE_IMAGE,
                    "creation_attempted": False, "configuration_verified": False,
                    "execution_attempted": False, "execution_performed": False,
                    "effective_controls_verified": False, "cleanup_verified": False,
                    "discard_worker_required": False, "runtime_verified": False,
                    "quality_gate_passed": False, "controls": {}, "filesystem_diagnostics": {}, "network_diagnostics": {}, "resource_diagnostics": {}}
    with tempfile.TemporaryDirectory(prefix="codeaudit-runtime-", dir="/tmp") as directory:
        probe = _RuntimeProbe(Path(directory))
        identity: str | None = None
        stage = "preflight"
        try:
            preflight = inspect_prerequisites(policy, LocalDockerInspector())
            stage = "create"
            result["creation_attempted"] = True
            identity = probe.create(policy, preflight["image_id"])
            stage = "configuration"
            if not probe.is_stopped(identity):
                raise DockerTransportError("Runtime probe configuration unavailable.")
            result["configuration_verified"] = True
            stage = "execution"
            result["execution_attempted"] = True
            output = probe.execute(identity)
            stage = "exit-state"
            if not probe.exited_cleanly(identity):
                raise DockerTransportError("Runtime probe exit state unverified.")
            result["execution_performed"] = True
            stage = "kernel-evidence"
            evidence = _decode(output)
            result["filesystem_diagnostics"] = filesystem_diagnostics(evidence)
            result["network_diagnostics"] = network_diagnostics(evidence)
            result["resource_diagnostics"] = resource_diagnostics(evidence)
            controls = validate_controls(evidence, policy)
            result["controls"] = controls
            result["effective_controls_verified"] = bool(controls) and all(controls.values())
            if not result["effective_controls_verified"]:
                result["failure_stage"] = stage
        except Exception:
            # No raw container stdout/stderr or arbitrary exception text in evidence.
            result["failure_stage"] = stage
        finally:
            if identity is not None:
                try:
                    # No force remove, kill or retry. On uncertainty discard VM.
                    probe.remove(identity)
                    result["cleanup_verified"] = probe.absent(identity)
                except Exception:
                    result["failure_stage"] = "cleanup"
    if result["effective_controls_verified"] and result["cleanup_verified"]:
        result["status"] = "fixed-runtime-probe-cleaned"
    else:
        result["discard_worker_required"] = result["creation_attempted"]
    return result


def main() -> int:
    if sys.argv[1:] != [ACKNOWLEDGEMENT]:
        print("Explicit disposable worker acknowledgement required.", file=sys.stderr)
        return 2
    result = run_probe()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "fixed-runtime-probe-cleaned" else 2


if __name__ == "__main__":
    raise SystemExit(main())
