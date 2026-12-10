# Phase 3.1 — sandbox threat model and execution contract

## Current status

Planning only. No target code, Docker daemon, image pull or container is
executed by this phase. A plan is not a runtime preflight, a passing test,
or proof of isolation. The static audit remains the default and unchanged.

## Trust boundary

The input may be AI-generated or malicious. Trust only the harness and its
protected configuration, independently approved digest-pinned runtime images,
the local Linux daemon and disposable worker VM. Never run hostile inputs on
a developer workstation or a worker holding production credentials.
Docker containers share a kernel; rootless Docker is defense in depth, not
a substitute for a disposable VM. Images may contain unsafe configuration
even when digest-pinned. Inspect and approve them separately.

## Required controls for future runner

| Threat | Required mitigation |
| --- | --- |
| Network access / exfiltration | Network none, no published ports, no sockets or inherited host environment |
| Privilege escalation | Nonroot UID/GID 65532, drop all capabilities, no-new-privileges, default or stronger seccomp and LSM; no privileged mode |
| Host data modification | Read-only root, fresh Python-only snapshot read-only, no other host mounts, no image-declared extra volumes |
| Resource exhaustion | Hard cgroup CPU, memory and PID limits; bounded tmpfs, no swap beyond memory, output cap, enforced deadline |
| Supply chain | Approved preloaded digest, no automatic pull, no target install or arbitrary image entrypoint |
| Orphan execution | Unique container identity, explicit stop/remove, verified cleanup even on timeout |
| Forged test results | Exit code alone is insufficient; independent acceptance evidence and explicit incomplete status |

The future runner must verify effective limits and daemon configuration
before starting a container. If any prerequisite or cleanup fails, return
INCOMPLETE. Never fall back to running target code on the host.

## Policy interface

`codeaudit-sandbox-plan --image <approved-registry/repository@sha256:digest>`
prints JSON. Substitute a real approved image reference; the angle-bracket
placeholder is not a command to run literally. Only explicit lowercase
registry/repository references with a 64-character SHA-256 digest are accepted.
Tags, custom registry ports and implicit registries are not supported in
this first version.

Defaults: 1000 CPU millicores, 512 MiB RAM, 64 PIDs, 60 seconds, 64 MiB tmpfs.
Limits are conservative engineering defaults, not benchmarks. Allowed
overrides: CPU 100–2000 millicores, memory 128–2048 MiB, PIDs 16–128,
timeout 1–300 seconds. No flags disable security controls.

Exit 0 indicates only a valid plan; exit 2 indicates invalid input.
The JSON always has status planned, execution_performed false,
runtime_verified false and quality_gate_passed false.

## Acceptance criteria before enabling execution

- Verify local daemon, Linux worker, trusted image digest and effective
  cgroup/network/mount/security controls.
- Test cleanup, missing image, timeout, OOM, nonzero exit, and bounded output
  on trusted synthetic fixtures only.
- Fail closed on unverifiable isolation, incomplete evidence or cleanup.
- Keep dynamic execution opt-in and separate from static audit verdicts.
- Document the limits of hidden tests, coverage and mutation evidence.

## References

- [Docker container create options](https://docs.docker.com/reference/cli/docker/container/create/)
- [Docker resource constraints](https://docs.docker.com/engine/containers/resource_constraints/)
- [Docker Engine security](https://docs.docker.com/engine/security/)
- [Docker rootless mode](https://docs.docker.com/engine/security/rootless/)
- [Docker none network driver](https://docs.docker.com/engine/network/drivers/none)

## Phase 3.2A — Docker adapter preparation

The internal `infrastructure/docker_plan.py` module builds an argument vector
for `docker create` (not `run` or `start`) and validates supplied image-inspect
data. It does not contact a daemon. The only planned entrypoint is a fixed
Python probe, not target code. The initial adapter targets Linux amd64 and
requires a compatible Docker Engine (25+) and Linux kernel (5.12+) for
recursive read-only mounts. It disables image health checks and persistent
container logging, sets a small shared-memory limit, and rejects ambiguous
mount paths. Image inspect evidence must match the approved reference and
platform and contain no declared volumes. No image signature, actual mount,
security profile, deadline, or cleanup has been verified yet. No new runtime
CLI is exposed. See the official Docker [bind mount documentation](https://docs.docker.com/engine/storage/bind-mounts/).

## Phase 3.2B — read-only transport and stopped-probe contract

The internal inspector permits only Docker info and approved digest image
inspect via `/usr/bin/docker` and `/var/run/docker.sock` on Linux. It uses a
fresh client config, minimal environment, 10-second command timeout and
1 MiB output cap. Daemon evidence must report Linux amd64, Docker 25+,
kernel 5.12+, cgroup v2, memory/swap/CPU/PID limit support and builtin
seccomp. This does not attest the daemon, VM or effective container isolation.
The stopped-probe lifecycle contract is exercised with fakes only. Its
concrete mutating adapter does not exist; no create/start/remove command is
exposed by the real transport. Ambiguous creation or cleanup is incomplete
and requires discarding the worker before reuse. No runtime CLI or actual
Docker integration test is enabled. The CLI subprocess timeout cannot
attest cancellation of daemon-side requests.

## Phase 3.2C — concrete stopped-container probe

The internal library function `probe_stopped_container(policy, trusted_disposable_worker=True)` explicitly opts in to creating, inspecting and removing a never-started fixed probe. It uses the preflight-approved local image ID, a unique container name and a fresh empty directory, never target files. The only mutation is create and non-force removal of the exact returned ID. Cleanup requires a successful full container listing with validated IDs. Any ambiguous creation, unexpected state or unverified removal requires discarding the dedicated worker. The caller assertion of trust is not VM attestation; the worker and daemon must be exclusive, trusted and disposable, with no concurrent container managers. The probe is not a test of effective runtime controls. No start, exec, pull or dynamic test command is exposed. The transport tests mock the daemon; real container lifecycle acceptance remains pending. See [Docker container removal](https://docs.docker.com/reference/cli/docker/container/rm/) and [container listing](https://docs.docker.com/reference/cli/docker/container/ls/).
