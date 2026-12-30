"""Build Docker create arguments; no subprocess or daemon access.

The caller must supply a fresh trusted snapshot directory and an approved
image. This is not an execution adapter and cannot verify runtime controls.
"""
from pathlib import PurePosixPath
import re

from ..domain.sandbox import SandboxPolicy

CONTAINER_NAME = re.compile(r"codeaudit-[0-9a-f]{32}")


def _has_control_characters(source: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in source)


def _snapshot_source(snapshot: PurePosixPath) -> str:
    source = str(snapshot)
    # Docker --mount uses comma-separated fields. Reject ambiguous paths
    # rather than allowing source paths to introduce additional mount options.
    if (not snapshot.is_absolute() or source == "/" or "," in source
            or _has_control_characters(source)
            or "\\" in source or '"' in source or ".." in snapshot.parts):
        raise ValueError("Expected an unambiguous absolute Linux snapshot path.")
    if not source.startswith("/") or source.startswith("//"):
        raise ValueError("Only Linux snapshot paths are supported.")
    return source


def build_create_args(policy: SandboxPolicy, snapshot: PurePosixPath, name: str) -> tuple[str, ...]:
    """Return argv for the future Linux Docker adapter, never a shell string."""
    if not isinstance(name, str) or CONTAINER_NAME.fullmatch(name) is None:
        raise ValueError("Expected a harness-generated container name.")
    source = _snapshot_source(snapshot)
    # Explicit rprivate propagation is required by recursive read-only
    # validation on Docker implementations; do not rely on implicit defaults.
    cpus = f"{policy.cpu_millis // 1000}.{policy.cpu_millis % 1000:03d}"
    memory = f"{policy.memory_mib}m"
    return (
        "create", "--name", name, "--pull=never", "--platform=linux/amd64",
        "--network=none", "--ipc=private", "--cgroupns=private",
        "--user=65532:65532", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges=true",
        "--restart=no", "--init", "--log-driver=none", "--no-healthcheck",
        "--shm-size=16m",
        "--cpus", cpus, "--memory", memory, "--memory-swap", memory,
        "--pids-limit", str(policy.pids), "--ulimit", "core=0:0",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777",
        "--mount", f"type=bind,src={source},dst=/workspace,readonly,bind-propagation=rprivate,bind-recursive=readonly",
        "--workdir=/workspace", "--env=HOME=/tmp", "--env=PYTHONDONTWRITEBYTECODE=1",
        "--entrypoint=/usr/local/bin/python", policy.image,
        "-I", "-B", "-c", "print('codeaudit-probe')",
    )


def _validate_repository_digest(policy: SandboxPolicy, digests: object) -> None:
    # Docker Hub official images may be represented by their familiar name.
    # Do not generalize this equivalence to arbitrary registries or namespaces.
    approved = {policy.image}
    official = re.fullmatch(r"docker\.io/library/([a-z0-9]+(?:[._-][a-z0-9]+)*@sha256:[0-9a-f]{64})", policy.image)
    if official is not None:
        approved.update((official[1], "library/" + official[1]))
    if (not isinstance(digests, list) or not all(isinstance(d, str) for d in digests)
            or not any(d in approved for d in digests)):
        raise ValueError("Approved repository digest absent.")


def _validate_image_volumes(config: object) -> None:
    if not isinstance(config, dict) or "Volumes" not in config:
        raise ValueError("Explicit image volume evidence absent.")
    volumes = config["Volumes"]
    if volumes is not None and not (isinstance(volumes, dict) and not volumes):
        raise ValueError("Image declares volumes or invalid volume evidence.")


def validate_image_evidence(policy: SandboxPolicy, document: object) -> str:
    """Validate required fields of Docker image-inspect data without I/O.

    This is evidence-shape validation, not signature verification or daemon
    attestation. The caller must obtain evidence from a trusted local daemon.
    """
    if not isinstance(document, list) or len(document) != 1:
        raise ValueError("Expected one inspected image.")
    image = document[0]
    if not isinstance(image, dict):
        raise ValueError("Invalid image evidence.")
    identity = image.get("Id")
    digests = image.get("RepoDigests")
    config = image.get("Config")
    if not isinstance(identity, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", identity) is None:
        raise ValueError("Image ID evidence invalid.")
    _validate_repository_digest(policy, digests)
    if image.get("Os") != "linux" or image.get("Architecture") != "amd64":
        raise ValueError("Image platform evidence invalid.")
    _validate_image_volumes(config)
    return identity
