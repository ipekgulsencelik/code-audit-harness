# Sandbox threat model and execution contract

## Current status

Phase 3.3 adds an opt-in runner, `codeaudit-sandbox-run`, that executes a
project's tests inside a disposable Docker container on a trusted local Linux
daemon. It enforces the controls below, checks the created container's
reported configuration before starting it, and fails closed: if Docker is
missing or any check, deadline, limit or cleanup fails, the result is
INCOMPLETE (exit 2). Target code never runs on the host. The harness never
pulls images. The static `codeaudit` command and its verdict are unchanged
and never run target code. See
[architecture](architecture.md#dynamic-verification-opt-in-sandbox-runner)
for the modules of each phase and [Phase 3.3](#phase-33--opt-in-test-runner)
below for the runner itself.

## Trust boundary

The input may be AI-generated or malicious. Trust only the harness and its
protected configuration, independently approved digest-pinned runtime images,
the local Linux daemon and disposable worker VM. Never run hostile inputs on
a developer workstation or a worker holding production credentials.
Docker containers share a kernel; rootless Docker is defense in depth, not
a substitute for a disposable VM. Images may contain unsafe configuration
even when digest-pinned. Inspect and approve them separately.

## Required controls for the runner

| Threat | Required mitigation |
| --- | --- |
| Network access / exfiltration | Network none, no published ports, no sockets or inherited host environment |
| Privilege escalation | Nonroot UID/GID 65532, drop all capabilities, no-new-privileges, default or stronger seccomp and LSM; no privileged mode |
| Host data modification | Read-only root, fresh Python-only snapshot read-only, no other host mounts, no image-declared extra volumes |
| Resource exhaustion | Hard cgroup CPU, memory and PID limits; bounded tmpfs, no swap beyond memory, output cap, enforced deadline |
| Supply chain | Approved preloaded digest, no automatic pull, no target install or arbitrary image entrypoint |
| Orphan execution | Unique container identity, explicit stop/remove, verified cleanup even on timeout |
| Forged test results | Exit code alone is insufficient; independent acceptance evidence and explicit incomplete status |

The runner verifies daemon prerequisites and the created container's
reported limits and isolation settings before starting it. If any prerequisite or cleanup fails, return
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

## Acceptance criteria for execution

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
The stopped-probe lifecycle contract is exercised with fakes only. (Phase
3.3 adds the concrete container commands in a separate runtime module; the
inspector itself stays read-only.) Ambiguous creation or cleanup is incomplete
and requires discarding the worker before reuse. No runtime CLI or actual
Docker integration test is enabled. The CLI subprocess timeout cannot
attest cancellation of daemon-side requests.

## Phase 3.3 — opt-in test runner

```
codeaudit-sandbox-run PATH --image <approved-registry/repository@sha256:digest> \
    [--runner unittest|pytest] [--cpu-millis N] [--memory-mib N] [--pids N] [--timeout-seconds N]
```

The image must already be pulled on the worker (`docker pull` by digest). It
needs `/usr/local/bin/python`, as in the official Python images, and pytest
if `--runner pytest` is used. Nothing is installed in the container.

Steps, each of which makes the result INCOMPLETE on failure:

1. **Preflight.** `docker info` and `docker image inspect` over
   `/var/run/docker.sock` must report Linux amd64, Docker 25+, kernel 5.12+,
   cgroup v2, memory/swap/CPU/PID limit support and builtin seccomp, and the
   approved digest with no declared volumes. A missing CLI, socket or daemon
   stops here; no fallback runs anything on the host.
2. **Snapshot.** Readable Python files are copied into a fresh temporary
   directory (same limits as the engine snapshot). Any unreadable entry,
   symlink or oversized file aborts the run.
3. **Create.** `docker create` from the verified local image ID (not the
   mutable reference) with a harness-generated name and the fixed test
   command: `python -I -B -m unittest discover` or
   `python -I -B -m pytest -p no:cacheprovider -o pythonpath=/workspace` (the
   snapshot root stays importable despite `-I`). Target files cannot choose
   the entrypoint, arguments, image or flags.
4. **Verify.** `docker container inspect` must report network `none`,
   read-only root, no privileged mode or added capabilities, `ALL`
   capabilities dropped, no-new-privileges, no unconfined profile, the exact
   memory (with no extra swap), CPU and PID limits, private IPC and no host
   namespaces, no binds, devices, ports or restart, the bounded `noexec`
   `/tmp` tmpfs, user `65532:65532`, and exactly one read-only bind of the
   snapshot at `/workspace`. Any mismatch stops before start.
5. **Run.** `docker start --attach` with the policy deadline and a 1 MiB
   output cap. On timeout or overflow the run is INCOMPLETE. The exit state
   is then read from `docker container inspect`, not from the CLI.
6. **Cleanup.** On every path, including a failed or ambiguous create,
   `docker rm --force` targets the exact generated name, and absence is
   verified with a name-anchored `docker ps --all` listing. Unverified
   cleanup makes the result INCOMPLETE and the worker must be discarded.

Result mapping:

| Outcome | Status | Exit |
| --- | --- | --- |
| Test command exited 0 and at least one test ran | `passed` | 0 |
| Test command exited 1 | `failed` | 1 |
| Docker missing or unsupported, snapshot error, unverified control, timeout, output over 1 MiB, OOM kill, no tests, any other exit code, unverified cleanup | `incomplete` | 2 |

The JSON always has `quality_gate_passed` false and `runtime_verified`
false, and does not include the test output (`raw_output_retained` false).
A `passed` result only means the test process exited 0. Code under review
controls that process and can forge its result, so it is not evidence for a
static audit verdict. Container settings are checked as reported by the
daemon, not attested by the kernel, and containers share the host kernel:
run hostile input on a disposable VM worker without credentials.

The runner was exercised end to end against Docker 29 with trusted
fixtures for passing and failing tests, blocked network, read-only workspace
and root, the non-root user, deadline, output cap, OOM kill and PID limit,
with every container removed. `tests/test_docker_integration.py` repeats the
main cases when `CODEAUDIT_SANDBOX_IMAGE` names a pulled approved image; the
`Sandbox integration` workflow runs it on GitHub-hosted Linux runners.

Fixes found while wiring the real daemon: Docker requires
`bind-propagation=rprivate` alongside `bind-recursive=readonly`; current
engines report Docker Hub digests in short form (`python@sha256:...`) and
omit an empty `Config.Volumes`. The image evidence check accepts both
without loosening the digest match.
