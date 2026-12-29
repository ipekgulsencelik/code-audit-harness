"""Validate daemon-reported configuration; not effective runtime attestation."""
from pathlib import PurePosixPath

from ..domain.sandbox import SandboxPolicy
from .docker_transport import DockerTransportError


def _require(condition: bool, category: str) -> None:
    if not condition:
        raise DockerTransportError("Stopped isolation configuration unverified.", category)


def _exact(row: dict, expected: dict) -> bool:
    return all(key in row and type(row[key]) is type(value) and row[key] == value
               for key, value in expected.items())


def _empty(row: dict, keys: tuple[str, ...]) -> bool:
    return all(key in row and row[key] in (None, [], {}) for key in keys)


def validate_resources(host: dict, policy: SandboxPolicy) -> None:
    memory = policy.memory_mib * 1024 * 1024
    _require(_exact(host, {"NanoCpus": policy.cpu_millis * 1_000_000,
                          "Memory": memory, "MemorySwap": memory,
                          "PidsLimit": policy.pids, "ShmSize": 16 * 1024 * 1024}),
             "isolation-resources")
    _require(host.get("Ulimits") == [{"Name": "core", "Hard": 0, "Soft": 0}],
             "isolation-resources")


def validate_privileges(host: dict, config: dict, expected_command: list[str]) -> None:
    _require(_exact(host, {"Privileged": False, "ReadonlyRootfs": True,
                          "Init": True, "IpcMode": "private", "CgroupnsMode": "private",
                          "PidMode": "", "NetworkMode": "none", "PublishAllPorts": False}),
             "isolation-privileges")
    _require(host.get("CapDrop") == ["ALL"] and
             host.get("SecurityOpt") == ["no-new-privileges=true"],
             "isolation-privileges")
    _require(_empty(host, ("CapAdd", "Devices", "DeviceRequests", "DeviceCgroupRules",
                          "PortBindings", "VolumesFrom", "Binds")), "isolation-privileges")
    _require(_exact(config, {"User": "65532:65532", "WorkingDir": "/workspace",
                            "Entrypoint": ["/usr/local/bin/python"],
                            "Cmd": expected_command}),
             "isolation-command")
    health = config.get("Healthcheck")
    _require(isinstance(health, dict) and health.get("Test") == ["NONE"],
             "isolation-command")
    _require(host.get("RestartPolicy") == {"Name": "no", "MaximumRetryCount": 0}
             and isinstance(host.get("LogConfig"), dict)
             and host["LogConfig"].get("Type") == "none", "isolation-lifecycle")


def validate_mounts(host: dict, row: dict, snapshot: PurePosixPath) -> None:
    declared = host.get("Mounts")
    if not isinstance(declared, list) or len(declared) != 1 or not isinstance(declared[0], dict):
        raise DockerTransportError("Stopped isolation configuration unverified.", "isolation-mounts")
    mount = declared[0]
    _require(_exact(mount, {"Type": "bind", "Source": str(snapshot),
                            "Target": "/workspace", "ReadOnly": True}),
             "isolation-mounts")
    options = mount.get("BindOptions")
    _require(isinstance(options, dict) and
             _exact(options, {"Propagation": "rprivate", "ReadOnlyForceRecursive": True}),
             "isolation-mounts")
    actual = row.get("Mounts")
    if not isinstance(actual, list) or len(actual) != 1 or not isinstance(actual[0], dict):
        raise DockerTransportError("Stopped isolation configuration unverified.", "isolation-mounts")
    _require(_exact(actual[0], {"Type": "bind", "Source": str(snapshot),
                                "Destination": "/workspace", "RW": False,
                                "Propagation": "rprivate"}), "isolation-mounts")
    _require(host.get("Tmpfs") == {"/tmp": "rw,nosuid,nodev,noexec,size=64m,mode=1777"},
             "isolation-mounts")


def validate_stopped_configuration(row: dict, policy: SandboxPolicy,
                                   snapshot: PurePosixPath, *,
                                   expected_command: list[str] | None = None) -> None:
    """Require positive configuration evidence; absent fields fail closed."""
    host, config = row.get("HostConfig"), row.get("Config")
    if not isinstance(host, dict) or not isinstance(config, dict):
        raise DockerTransportError("Stopped isolation configuration unverified.", "isolation-shape")
    validate_resources(host, policy)
    command = expected_command if expected_command is not None else ["-I", "-B", "-c", "print('codeaudit-probe')"]
    validate_privileges(host, config, command)
    validate_mounts(host, row, snapshot)
