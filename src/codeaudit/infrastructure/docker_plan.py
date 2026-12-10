"""Build Docker create arguments; no subprocess or daemon access.

The caller must supply a fresh trusted snapshot directory and an approved
image. Execution and runtime checks live in ``docker_runtime.py``.
"""
from pathlib import PurePosixPath
import re

from ..domain.sandbox import SandboxPolicy

CONTAINER_NAME = re.compile(r"codeaudit-[0-9a-f]{32}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
WORKSPACE = "/workspace"
TMPFS = "rw,nosuid,nodev,noexec,size=64m,mode=1777"

# Fixed container commands. Target code never chooses the entrypoint or its
# arguments; it only supplies the read-only files under /workspace.
PROBE_COMMAND = ("-I", "-B", "-c", "print('codeaudit-probe')")
TEST_COMMANDS = {
    "unittest": ("-I", "-B", "-m", "unittest", "discover",
                 "-s", WORKSPACE, "-t", WORKSPACE),
    # -I drops the working directory from sys.path; pythonpath restores only
    # the read-only snapshot root so `import app` works from tests/.
    "pytest": ("-I", "-B", "-m", "pytest", "-p", "no:cacheprovider", "-q",
               "--rootdir=" + WORKSPACE, "-o", "pythonpath=" + WORKSPACE, WORKSPACE),
}
ALLOWED_COMMANDS = frozenset((PROBE_COMMAND, *TEST_COMMANDS.values()))


def build_create_args(policy: SandboxPolicy, snapshot: PurePosixPath, name: str, *,
                      image: str | None = None,
                      command: tuple[str, ...] = PROBE_COMMAND) -> tuple[str, ...]:
    """Return argv for the Linux Docker adapter, never a shell string.

    ``image`` may be the verified local image ID (``sha256:...``) of the
    approved reference, so the container is created from exactly the image
    whose evidence was checked. ``command`` must be one of the fixed commands.
    """
    if not isinstance(name, str) or CONTAINER_NAME.fullmatch(name) is None:
        raise ValueError("Expected a harness-generated container name.")
    if image is None:
        image = policy.image
    if image != policy.image and (not isinstance(image, str) or IMAGE_ID.fullmatch(image) is None):
        raise ValueError("Expected the approved reference or a verified image ID.")
    if command not in ALLOWED_COMMANDS:
        raise ValueError("Unsupported container command.")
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
        "--tmpfs", "/tmp:" + TMPFS,
        "--mount", f"type=bind,src={source},dst={WORKSPACE},readonly,bind-propagation=rprivate,bind-recursive=readonly",
        "--workdir=" + WORKSPACE, "--env=HOME=/tmp", "--env=PYTHONDONTWRITEBYTECODE=1",
        "--entrypoint=/usr/local/bin/python", image, *command,
    )


def familiar_reference(reference: str) -> str:
    """Docker reports Docker Hub digests in short form (``python@sha256:...``)."""
    for prefix in ("docker.io/library/", "docker.io/"):
        if reference.startswith(prefix):
            return reference[len(prefix):]
    return reference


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
    # Newer engines omit an empty Volumes field, so a missing key means none.
    if (not isinstance(identity, str) or IMAGE_ID.fullmatch(identity) is None
            or not isinstance(digests, list)
            or not ({policy.image, familiar_reference(policy.image)} & set(
                d for d in digests if isinstance(d, str)))
            or image.get("Os") != "linux" or image.get("Architecture") != "amd64"
            or not isinstance(config, dict)
            or config.get("Volumes") not in (None, {})):
        raise ValueError("Image identity, platform or volume configuration is unverified.")
    return identity
