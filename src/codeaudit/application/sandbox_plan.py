"""Describe required runtime controls; this module cannot launch a process."""
from ..domain.sandbox import SandboxPolicy


def build_sandbox_plan(policy: SandboxPolicy) -> dict:
    """A valid plan is neither runtime preflight nor evidence of safe execution."""
    return {
        "schema_version": 1,
        "status": "planned",
        "runtime": "docker-linux",
        "execution_performed": False,
        "runtime_verified": False,
        "quality_gate_passed": False,
        "image": policy.image,
        "required_controls": {
            "pull": "never",
            "network": "none",
            "user": "65532:65532",
            "read_only_root": True,
            "drop_capabilities": ["ALL"],
            "no_new_privileges": True,
            "privileged": False,
            "host_namespaces": False,
            "host_environment_inherited": False,
            "host_secrets": False,
            "docker_socket_mounted": False,
            "mount_policy": "fresh-python-snapshot-read-only",
            "workspace": "/workspace",
            "tmpfs_mib": 64,
            "tmpfs_options": ["nosuid", "nodev", "noexec"],
            "cpu_millis": policy.cpu_millis,
            "memory_mib": policy.memory_mib,
            "memory_plus_swap_mib": policy.memory_mib,
            "pids": policy.pids,
            "timeout_seconds": policy.timeout_seconds,
            "restart": "no",
            "raw_output_retained": False,
        },
        "required_runtime_checks": [
            "trusted-local-linux-daemon-and-preloaded-approved-image",
            "verify-image-digest-and-image-config-no-extra-volumes",
            "verify-effective-isolation-and-cgroup-limits-before-start",
            "bounded-output-and-enforced-wall-clock-deadline",
            "stop-and-remove-container-on-every-path",
            "no-host-code-execution-fallback",
        ],
        "limitations": [
            "No Docker daemon was contacted.",
            "The image reference was validated syntactically, not authenticated.",
            "This plan enforces nothing; codeaudit-sandbox-run applies and checks these controls.",
            "Containers share a kernel; hostile workloads require a dedicated disposable VM.",
        ],
    }
