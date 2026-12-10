"""Build Docker create arguments; no subprocess or daemon access.

The caller must supply a fresh trusted snapshot directory and an approved
image. This is not an execution adapter and cannot verify runtime controls.
"""
from pathlib import Path
import re

from ..domain.sandbox import SandboxPolicy

CONTAINER_NAME = re.compile(r"codeaudit-[0-9a-f]{32}")


def build_create_args(policy: SandboxPolicy, snapshot: Path, name: str) -> tuple[str, ...]:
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
        "--restart=no", "--init", "--log-driver=none",
        "--cpus", cpus, "--memory", memory, "--memory-swap", memory,
        "--pids-limit", str(policy.pids), "--ulimit", "core=0:0",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777",
        "--mount", f"type=bind,src={source},dst=/workspace,readonly,bind-recursive=readonly",
        "--workdir=/workspace", "--env=HOME=/tmp", "--env=PYTHONDONTWRITEBYTECODE=1",
        "--entrypoint=/usr/local/bin/python", policy.image,
        "-I", "-B", "-c", "print('codeaudit-probe')",
    )
