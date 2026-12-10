"""Build Docker create arguments; no subprocess or daemon access.

The caller must supply a fresh trusted snapshot directory and an approved
image. This is not an execution adapter and cannot verify runtime controls.
"""
from pathlib import PurePosixPath
import re

from ..domain.sandbox import SandboxPolicy

CONTAINER_NAME = re.compile(r"codeaudit-[0-9a-f]{32}")


def build_create_args(policy: SandboxPolicy, snapshot: PurePosixPath, name: str) -> tuple[str, ...]:
    """Return argv for the future Linux Docker adapter, never a shell string."""
    if not isinstance(name, str) or CONTAINER_NAME.fullmatch(name) is None:
        raise ValueError("Expected a harness-generated container name.")
    source = str(snapshot)
    # Docker --mount uses comma-separated fields. Reject ambiguous paths
    # rather than allowing source paths to introduce additional mount options.
    if (not snapshot.is_absolute() or source == "/" or "," in source
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in source)
            or "\\" in source or '"' in source or ".." in snapshot.parts):
        raise ValueError("Expected an unambiguous absolute Linux snapshot path.")
    if not source.startswith("/") or source.startswith("//"):
        raise ValueError("Only Linux snapshot paths are supported.")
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
        "--mount", f"type=bind,src={source},dst=/workspace,readonly,bind-recursive=readonly",
        "--workdir=/workspace", "--env=HOME=/tmp", "--env=PYTHONDONTWRITEBYTECODE=1",
        "--entrypoint=/usr/local/bin/python", policy.image,
        "-I", "-B", "-c", "print('codeaudit-probe')",
    )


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
    if (not isinstance(identity, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", identity) is None
            or not isinstance(digests, list) or policy.image not in digests
            or image.get("Os") != "linux" or image.get("Architecture") != "amd64"
            or not isinstance(config, dict) or "Volumes" not in config
            or config["Volumes"] not in (None, {})):
        raise ValueError("Image identity, platform or volume configuration is unverified.")
    return identity
