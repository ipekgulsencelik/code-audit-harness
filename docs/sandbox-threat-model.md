# Phase 3.1 — sandbox threat model and execution contract

## Current status

Planning, read-only inspection and an internal stopped-container probe are implemented. Separate CI-only fixed synthetic fixtures have also exercised twelve selected runtime controls, OOM and cooperative timeout termination. No audited target code is executed. Each integration job explicitly provisions a digest-pinned fixture outside the harness. Phase 3.2B adds a read-only transport that can query
the local Docker daemon (`docker info`, `docker image inspect`), but it is not
wired into any command. A plan is not a runtime preflight, a passing test, or
proof of isolation. The static audit remains the default and unchanged. See
[architecture](architecture.md#dynamic-verification-planning-and-inspection-only)
for the modules of each phase.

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

## Phase 3.2C — reconciled stopped-container probe

The internal library function `probe_stopped_container(policy, trusted_disposable_worker=True)` opts in to creating, inspecting and removing a never-started fixed probe on an independently trusted disposable worker. It uses the inspected local image ID and a fresh empty directory. No target files are accepted. Cleanup removes only the returned ID without force and verifies absence using a successful container listing. Any ambiguous creation, unexpected state or unverified removal requires discarding the worker. The caller's trust assertion does not attest the VM or daemon. No start, exec, pull or dynamic test CLI is exposed. The concrete adapter is covered by mocks; real Docker integration and effective runtime isolation remain unverified.

## Phase 3.2E — real stopped-container integration

A dedicated GitHub-hosted Linux workflow checks the actual local Docker daemon.
It explicitly provisions the fixed official Python image reference in
`config/stopped-probe-image.txt`, using Docker Hub's published index digest
for `python:3.12.16-slim-bookworm` (see [source](https://hub.docker.com/layers/library/python/3.12-slim-bookworm?tab=layers)).
The fixture is selected solely for never-started lifecycle testing, not approved
for runtime execution or attested as vulnerability-free. No mutable tag fallback,
no target mount, no container start, run or exec, no credentials or self-hosted
runner. Fork PR jobs are excluded. The harness itself never pulls images.
The evidence checker requires exact complete create/stopped/cleanup evidence
and false execution, runtime verification and quality-gate flags. The hosted
worker must be discarded on uncertain cleanup; job failure ends the job, with
no retry on a different daemon or host execution. The runner and daemon remain
trusted prerequisites. Successful CI proves only the stopped lifecycle on the
tested worker; effective isolation and resource controls require separate runtime
acceptance tests. Initial live CI verification is pending.

### Image inspection compatibility

Initial real integration runs 48621397365 and 48621439048 downloaded the
approved fixture but failed closed during image evidence validation, before
container creation. The old combined validation error did not identify the
specific failed field. Docker API 1.52 omits unset image Config fields, including
Volumes; see the [Engine API version history](https://docs.docker.com/reference/api/engine/version-history/).
The read-only image inspection command now explicitly requests API 1.44
(the Docker 25 baseline), retaining the requirement for an explicit empty or
null Volumes field. All other Docker commands retain normal API negotiation.
No API fallback is used. Docker Hub official library image evidence may use
the familiar repository name or library-prefixed name, but the digest must
match exactly; other registries require an exact approved reference. Fixed
validation error categories distinguish ID, digest, platform and volume
failures without including raw daemon data. This compatibility correction
requires fresh real integration evidence; it is not a confirmed root cause
or a runtime isolation result.

### Lifecycle failure diagnostics

Runs [48622260019](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48622260019) and [48622268256](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48622268256) passed reported daemon and image prerequisites but returned incomplete lifecycle evidence with creation attempted, cleanup unverified and worker discard required. The failed operation is not identifiable from that report. To diagnose the next attempt, the transport drains stdout and stderr concurrently under the existing shared 1 MiB limit and deadline. It emits only fixed failure categories, never raw stderr. Incomplete lifecycle reports now identify the failed stage (preflight, create, identity, inspection/state, remove or absence) and a bounded diagnostic category. Cleanup failures take precedence in this diagnostic. These categories are hints, not proof of the daemon's actual state. Successful evidence has the unchanged exact schema. No create retry, force removal, start or relaxation of the isolation plan is introduced. The CI worker must still be discarded whenever required. Real lifecycle validation remains pending.

### Recursive read-only mount compatibility

Real CI runs 48622982794 and 48622993247 reported `create / mount-rejected`.
The mount builder now explicitly sets `bind-propagation=rprivate` in addition
to `readonly,bind-recursive=readonly`, rather than relying on the default.
See [Docker bind mount documentation](https://docs.docker.com/engine/storage/bind-mounts/).
This is a compatibility correction, not a proven root cause; the previous
category did not distinguish missing sources or rejected recursive options.
New fixed categories distinguish source absence, propagation rejection and
recursive-read-only rejection. No fallback to writable or non-recursive
mounts is introduced; ambiguous creation still requires worker discard.
Live validation remains pending.

## Phase 3.3A — stopped isolation configuration evidence

PR #38 verified the never-started lifecycle and cleanup in runs
[48626285307](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48626285307) and [48626296495](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48626296495).
The next stage validates the actual container inspect response before any
future runtime test: numeric CPU, RAM, swap, PID and shared-memory bounds,
core ulimit, non-root UID/GID, no-new-privileges, capability drop, private
namespaces, network none, read-only root, exact bind source/destination and
recursive read-only/private propagation, tmpfs options, fixed command,
healthcheck, restart and logging configuration. Missing or mismatched required
fields are rejected; fixed failure categories identify the affected control.
The daemon-reported fields follow the [Engine API schema](https://docs.docker.com/reference/api/engine/).
The concrete probe records configuration_verified only after validation;
CI evidence schema v2 requires that flag as well as successful cleanup.
No start/run/exec, target code, or automatic fallback is introduced. These
checks are not an exhaustive container policy attestation, effective kernel
control verification or a live vulnerability assessment. Configuration shape
compatibility on the actual daemon remains to be tested. Runtime, execution
and quality-gate flags remain false.

### Initial live configuration evidence

PR #39 runs [48627522633](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48627522633) and [48627569138](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48627569138) both reported configuration_verified and cleanup_verified true, with execution_performed and runtime_verified false. The separate multi-engine self-audit blocked merge on two MYPY-index findings in docker_isolation.py (lines 58 and 69 in head 26be9803d8bc488a07e82dedd6a62b3795509506). The Python 3.13 SARIF artifact 16443779636 confirms the locations. Replace helper-based mount shape checks with explicit guards so the type checker can narrow the list before indexing; add malformed-list coverage. No evidence requirements have been weakened. Fresh full CI remains necessary before merge or the next runtime stage.

## Phase 3.3B — selected effective runtime controls (fixed fixture)

PR #39 completed stopped configuration and cleanup verification in runs
[48629918746](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48629918746)
and [48629934901](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48629934901).
The first runtime integration uses a separate CI-only fixed synthetic program
in `scripts/runtime_probe_fixture.py`. No external command, target source or
image reference is accepted by its CLI. The image digest is the same official
Python test fixture used for the stopped probe; it is not vulnerability-vetted.
Only a trusted disposable GitHub-hosted Linux worker may run this integration;
fork PR jobs are excluded. No credentials are provided to the fixture.
The adapter creates a fresh empty read-only snapshot and verifies the exact
container identity, stopped state, selected configuration and fixed command
before invoking an attached start for the owned container. The transport
retains the 10-second command deadline and shared 1 MiB output cap. On
uncertain execution or cleanup, the disposable worker must be discarded. No
retry, force removal, arbitrary command, exec or host execution fallback.
The fixed program reads kernel-reported UID/GID/groups, capability masks,
NoNewPrivs, Seccomp, visible network interfaces, cgroup namespace view,
CPU/memory/swap/PID limits, root/workspace mount flags and tmpfs/shm sizes.
Exact expected controls, clean exited state and independently verified removal
are required. The report exposes only fixed control verdicts and stages.
No actual network traffic, resource exhaustion, write attempt, timeout or OOM
stress is exercised in this first probe. Kernel-reported settings are not
proof against malicious workloads, kernel vulnerabilities, or all namespace
and mount escapes. The `runtime_verified` and `quality_gate_passed` flags
remain false even when `effective_controls_verified` is true. The stopped
adapter remains non-starting when used by its existing entry point. The
initial real runtime CI is pending. Full runtime isolation, image approval,
worker disposal enforcement outside hosted CI and arbitrary target execution
remain out of scope.

### Phase 3.3B — filesystem behavior acceptance

The eight initial kernel control groups, clean exit and cleanup were verified in
[push run 48631384527](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48631384527)
and [PR run 48631428242](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48631428242)
(PR #40). These were observations, not active write-denial tests.
The next fixed fixture attempts exclusive creation at two fixed synthetic paths
under the root filesystem and the empty snapshot mount. Only EROFS at creation
counts as read-only evidence; EACCES, existing files and other errors are not
accepted. Unexpected creation is a failure even if a later write fails; the
fixture attempts to remove only the file it just created. A positive control
creates, reads and deletes a small fixed file in /tmp. Nothing is overwritten.
The new filesystem_behavior verdict is independently required in addition to
all eight previous control groups. The report schema is version 2. A failure
remains incomplete even with verified container cleanup; worker discard is
required. Actual write-denial verification awaits new CI. Network behavior,
CPU/PID/memory exhaustion, timeout, OOM, arbitrary target execution and full
runtime isolation remain unverified.

### Filesystem fixture correction

PR #41 initial runs [48634950628](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48634950628) and [48634994657](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48634994657) passed all eight prior control groups and cleanup but failed the combined filesystem behavior verdict. Individual write results were not retained, so the exact failed subtest is unknown. Normal directory DAC permissions may prevent the EROFS-specific test from reaching the read-only filesystem check. The root probe now uses fixed /var/tmp on the root mount, requires other-write and search permission bits, and rejects symlinks or separate mounts at /var or /var/tmp. The runtime-only adapter requires a private owner-controlled 0700 parent and sets 01733 on its fresh empty synthetic snapshot directory, never an audited target. The actual container mount remains recursive read-only. EROFS is still required; DAC denial, existing files, invalid fixture permissions/mounts and unexpected successful creation all fail. Separate allowlisted outcome diagnostics and the /tmp round-trip verdict are included in the report. This correction is a hypothesis to be tested by new CI, not proof of the original failure cause. No runtime claim or network testing is added.

### Phase 3.3B — IPv4 network behavior acceptance

PR #41 verified all nine prior control groups, including EROFS on the root
and workspace creation attempts and the positive /tmp round trip, in
[push run 48636204042](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48636204042)
and [PR run 48636216833](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48636216833).
The next fixed fixture requires both sysfs and socket interface inventories
to contain only lo before the network operations. A bounded UDP round trip
on IPv4 loopback is the positive control. A separate UDP connect to the fixed
numeric TEST-NET-1 documentation address performs a route lookup without
sending a datagram; only ENETUNREACH is accepted. No DNS, external payload,
remote listener or caller-supplied destination. Timeouts, unexpected routes,
permission errors and invalid evidence do not satisfy the gate. Runtime
schema v3 requires the tenth network behavior verdict in addition to all
prior controls and verified cleanup. Reports retain only fixed outcomes.
This is one IPv4 routing observation and local communication test, not a
packet-capture proof, IPv6 verification, arbitrary destination testing or
full network isolation certification. Live verification is pending. OOM,
resource exhaustion, timeout and arbitrary target execution remain unverified.

### Phase 3.3B — bounded CPU and PID behavior acceptance

PR #42 verified all ten previous controls including local UDP loopback and
ENETUNREACH for the fixed IPv4 route lookup in
[push run 48637015903](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48637015903)
and [PR run 48637060216](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48637060216).
The next fixed synthetic fixture checks the exact private cgroup view, CPU,
PID, memory and swap limits before any resource exercise. The PID check runs
first so that exiting CPU workers cannot inflate its initial task count.
An inflated baseline can leave the final creation attempt within the limit
and prevent observation of the required rejection. The CPU check starts two
finite hashing threads with a shared 0.8-second deadline and finite iteration
caps, requiring both to complete and a positive delta in cpu.stat nr_throttled.
CPU contention or insufficient parallel scheduling may make this test
incomplete; no retry or relaxation is allowed. A separate bounded PID test
uses waiting threads, no child processes or recursive creation. It attempts
at most the remaining capacity up to the fixed 64-task cgroup limit plus one
additional creation, with a two-second wait deadline, explicit release and
bounded joins. It requires the peak at 64, a rejected creation, exactly one
increment in pids.events max and return to the baseline task count. An
unexpected extra thread or missing event/recovery fails closed. The fixture
runs only after the existing stopped-configuration gate on a trusted hosted
disposable worker. Runtime schema v4 requires twelve control groups and
bounded numeric/boolean resource diagnostics. Actual enforcement remains
pending new CI. No deliberate OOM, external traffic, arbitrary code, general
runtime approval or daemon-side timeout cancellation is introduced.

### Phase 3.3B — bounded memory/OOM acceptance

PR #43 verified all twelve preceding control groups, including a CPU throttling
counter delta of 9, PID baseline 2, peak 64, one rejection event and recovery, in
[push run 48638908623](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48638908623)
and [PR run 48638951769](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48638951769).
The separate OOM workflow uses a fresh GitHub-hosted disposable Linux worker,
the existing digest-pinned test image and an empty read-only snapshot. Fork
PRs are excluded. Its policy reduces memory to 128 MiB, disallows additional
swap, retains all other stopped configuration controls and requires the exact
fixed program. The program checks private cgroup and resource prerequisites,
UID/GID and loopback-only interface inventory before allocating. It has a
finite allocation ceiling of 160 MiB and a three-second monotonic deadline
checked before each allocation, with no child processes, disk or network I/O.
Each of the 20 possible 8 MiB allocations follows a 50 ms pause inside
that deadline to separate memory pressure from container startup.
The host verifies stopped configuration immediately before starting the owned
container, then requires a successful bounded Docker wait command returning
137 and an independent inspection of the exact container ID, name and image
with exited state, OOMKilled true, ExitCode 137, PID zero and no daemon error.
Only an explicit false OOMKilled flag on an otherwise valid terminal exit
permits further inspection of the same owned container. After the first
inspection, at most four additional reads follow delays of 0.1, 0.3, 0.6 and
1.0 seconds. Each additional read has a two-second transport timeout.
Malformed evidence, identity drift or transport errors stop the check.
Normal completion, Python MemoryError, timeout or exit 137 without OOMKilled
cannot pass. Non-force removal and verified absence are required. Ambiguous
creation, execution or cleanup requires worker discard; no retry or daemon-side
kill fallback. The report retains only fixed booleans and failure stages.
The twelve earlier control groups remain separately required. Actual OOM
acceptance is pending new CI; daemon state is not an independent kernel event
trace. No comprehensive runtime approval, arbitrary target execution, live
image vulnerability attestation or daemon-side timeout cancellation is claimed.

### Phase 3.3B — bounded timeout and termination acceptance

PR #44 verified fixed memory/OOM acceptance and cleanup in
[push run 48639922493](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48639922493)
and [PR run 48639972903](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48639972903).
A separate hosted workflow runs one fixed finite 30-second sleep fixture
with a SIGTERM handler exiting 42. After exact stopped configuration and
policy validation, the adapter starts the owned container and waits using
a three-second client command deadline (existing maximum remains ten
seconds). Only a classified timeout qualifies, and independently inspected
running state after timeout is mandatory. Before stop, inspect again and
require exact ID, name, image and running state. Stop sends SIGTERM with a
two-second grace period; only matching exited state with fixture exit 42,
PID zero, OOMKilled false and no daemon error is accepted. Docker may
escalate to SIGKILL after its grace period; this does not count as graceful
success. Removal rechecks owned inactive state and uses no force, followed
by verified absence. Unexpected results or ambiguous cleanup require
worker discard, without retries. The fixture exits naturally after its finite
sleep if not terminated; natural exit is not accepted as timeout evidence.
The deadline applies to the wait command, not the entire lifecycle. A Docker
client timeout alone is never sufficient evidence of daemon cancellation.
This tests one cooperative fixture, not arbitrary process-tree termination,
strict end-to-end deadlines, noncooperative workload handling or general
runtime approval. New live CI is pending. Existing twelve controls and OOM
acceptance remain separate mandatory checks.

### Phase 3.4A — isolated test evidence contract (non-executing)

PR #45 verified the cooperative timeout fixture in
[push run 48641076029](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48641076029)
and [PR run 48641126729](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48641126729).
All eighteen push/PR jobs and 428 unit tests passed. These are synthetic
acceptance observations, not approval of arbitrary target execution.

The new immutable request binds the exact validated SandboxPolicy, canonical
SHA-256 snapshot identifier, canonical SHA-256 suite identifier and expected
case inventory (1–10000). No filesystem path, arbitrary command, executable,
environment or runner configuration is accepted. Digest syntax is not
content authentication. The future runner protocol has no implementation
or registration. The evidence assessor is pure and validates report
consistency only. Completion, exact request match, positive expected case
inventory, mutually exclusive counts, zero skipped cases, matching exit
code (0 for all passing, 1 for test failures/errors) and exact true safety
flags are required for a reported verdict. Timeout, OOM, infrastructure
failure, inconsistent or missing evidence produce incomplete. Safety flags
are untrusted assertions until a trusted host independently verifies them.
Even a consistent reported-pass leaves runtime_verified and
quality_gate_passed false. The assessment is not wired into any CLI,
static verdict or execution path. The next steps must implement authenticated
snapshot/suite provenance, trusted out-of-process result collection, actual
whole-run deadline enforcement, robust noncooperative termination and
worker disposal. In-process tests or target-controlled stdout cannot be
treated as trustworthy evidence. Live CI for the new contract is pending.

### Phase 3.4B — immutable bundle content integrity

PR #46 passed all 441 tests on Python 3.11–3.13 and 18 push/PR CI jobs ([CI](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48642963977)). Separate TargetBundle and TestSuiteBundle dataclasses accept immutable tuples of exact SourceFile records with byte payloads. Each inventory is nonempty and bounded to 4000 files, 1,000,000 bytes per file and 32,000,000 bytes total. Paths use restricted ASCII relative Python-only syntax, at most 240 characters and 80 per component; duplicates, case-folded conflicts, file/directory conflicts and traversal are rejected. These are deliberately narrower Linux-oriented names, not a universal platform path policy. The suite binds 1–10000 distinct restricted ASCII case IDs of at most 240 characters. No test discovery or execution is performed. SHA-256 framing v1 begins with codeaudit-bundle-v1 and a NUL byte, then length-prefixed domain label (target or suite), 8-byte big-endian file count, sorted path and raw content frames, 8-byte case count and sorted case-ID frames. Each frame has an 8-byte big-endian length. Empty file bytes are allowed. No normalization of file content or line endings. Matching requires both digests and the suite count to equal the request. Hashes identify bytes and declared case inventory, not provenance, authenticity, actual discovered tests, file permissions, dependencies, or all runtime inputs. A malicious caller who controls both request and bundles can construct matching digests. Only an independently trusted request can anchor integrity; signed provenance or separately approved manifests, per-case execution evidence, safe materialization and revalidation before use remain prerequisites. Existing static snapshots are unchanged. No filesystem I/O or execution adapter is introduced. Live CI is pending.

### Phase 3.4B.2 — private Linux materialization

PR #47 passed 453 tests on all three supported Python versions and 18 push/PR CI jobs ([CI](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48643894284)). The new infrastructure adapter stages only previously validated in-memory target and suite records after exact request binding. A fresh temporary root under /tmp has separate target and suite children. Owner-private directories (0700), exclusive file creation, descriptor-relative directory traversal with O_NOFOLLOW, owner/device checks and read-only owner file modes (0400) are required. Verification enumerates exactly the expected inventory, rejecting extra or missing entries (including non-Python files and empty directories), symlinks, hard links, special files and metadata drift. Reads are bounded by expected byte lengths; file bytes are compared and both reconstructed bundles are rehashed against the request. No test imports or subprocesses are used. Context exit removes the temporary staging tree, including when the caller raises; preparation/verification errors fail closed. The suite case IDs remain the declared in-memory inventory, not a discovered execution result. This is Linux-only staging for a trusted local worker with no concurrent same-UID writers or hostile mount actors; descriptor checks are not a hostile-host or race-free immutability guarantee. Owner permissions can be changed, same-device mount substitution is not excluded, and content can change after verification. The 0700/0400 staging tree is not yet a non-root runtime mount. Authenticated provenance, runtime-readable immutable handoff, repeated validation at the execution boundary, independent result collection and verified worker disposal remain prerequisites. No execution authorization, actual sandbox mount or CLI integration is introduced. Fresh CI pending.

### Phase 3.4B.3 — independently pinned approval matching

PR #48 passed 466 tests on the supported Python matrix and all 18 push/PR CI jobs ([CI](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48644842455)). A new bounded ASCII JSON manifest (maximum 8192 bytes) describes one exact run. Its v1 schema contains schema_version, snapshot_digest, suite_digest, expected_cases and policy. The policy must explicitly contain image, cpu_millis, memory_mib, pids and timeout_seconds. The loader rejects unknown, missing or duplicate fields, nonstandard constants, malformed encoding and invalid policy/request values. It first verifies the raw manifest SHA-256 against a mandatory externally supplied trusted digest, without canonicalization or fallback. The trust anchor must originate in protected configuration independent of target code, candidate and manifest; a caller controlling both pin and manifest can self-approve. The application then compares the full approved request to the candidate and independently recomputes both bundle digests and case count. An approval match means only content consistency with that supplied trust anchor. It never grants execution_authorized, runtime_verified or quality_gate_passed. There is no protected pin provisioning or file loading path, cryptographic signature or signer authentication, freshness, revocation, replay prevention, actual test discovery, runtime mount or execution integration. The image reference is bound but not vulnerability-vetted or authenticated by this check. Deployment must independently protect the pin and review the suite and image; test data must not become an approval source. Fresh CI is pending.

### Phase 3.4B.4 — registered and signed approvals

PR #50 verified the immutable approval pin registry with 487 tests on Python 3.11–3.13 and 18 successful CI jobs. The signed-approval adapter now binds a bounded manifest to a registered, active Ed25519 public key using a versioned domain-separated message, and separately requires an active approval pin and exact bundle matching. The static package remains dependency-free; a separate hash-locked CI profile installs the optional cryptography backend and checks advisories. CI run 48845842661 passed 498 tests without skips on all three supported Python versions and passed the multi-engine quality gate. The backend-absent test profile intentionally skips six cryptographic tests. No runtime authorization, durable replay prevention, protected registry provisioning or trusted clock implementation is provided. Registry identity is only as reliable as its independent provisioning. Fresh CI and review are required for subsequent changes.
