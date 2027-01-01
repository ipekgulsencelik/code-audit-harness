"""Conservative validation of reported Docker prerequisites, not attestation."""
import re

from ..domain.sandbox import SandboxPolicy
from .docker_transport import DockerTransportError


def _validate_platform_versions(document: dict) -> None:
    """Require the supported platform and minimum reported versions."""
    if document.get("OSType") != "linux" or document.get("Architecture") != "x86_64":
        raise DockerTransportError("Linux amd64 daemon required.")
    version = re.match(r"^([0-9]{1,4})\.", str(document.get("ServerVersion", "")))
    kernel = re.match(r"^([0-9]{1,4})\.([0-9]{1,4})(?:[.-]|$)", str(document.get("KernelVersion", "")))
    if (version is None or int(version[1]) < 25 or kernel is None
            or (int(kernel[1]), int(kernel[2])) < (5, 12)):
        raise DockerTransportError("Required Docker or kernel version unavailable.")


def validate_daemon_info(document: dict) -> None:
    if not isinstance(document, dict):
        raise DockerTransportError("Invalid daemon evidence.")
    _validate_platform_versions(document)
    if any(document.get(key) is not True for key in
           ("MemoryLimit", "SwapLimit", "CpuCfsQuota", "PidsLimit")):
        raise DockerTransportError("Required resource limit support unavailable.")
    if document.get("CgroupVersion") != "2":
        raise DockerTransportError("Cgroup v2 required.")
    options = document.get("SecurityOptions")
    if not isinstance(options, list) or not all(isinstance(x, str) for x in options):
        raise DockerTransportError("Security options unavailable.")
    if "name=seccomp,profile=builtin" not in options:
        raise DockerTransportError("Seccomp evidence unavailable.")


def inspect_prerequisites(policy: SandboxPolicy, inspector) -> dict:
    """Reported prerequisites only; never creates or starts a container."""
    validate_daemon_info(inspector.info())
    identity = inspector.image_identity(policy)
    if not isinstance(identity, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", identity) is None:
        raise DockerTransportError("Invalid image identity.")
    return {
        "status": "prerequisites-reported",
        "image_id": identity,
        "execution_performed": False,
        "runtime_verified": False,
        "quality_gate_passed": False,
    }
