# Security model

CodeAudit Harness is a review gate for code you have not reviewed yet,
including code written by AI agents. It is designed to fail safely when the
code under review is hostile. It is **not** a sandbox or a security boundary,
and a PASS is not a security certification.

## What the harness guarantees

- **Target code is never executed.** Source is parsed with `ast.parse` and
  compiled only to surface compiler-level syntax errors. The compiled code is
  never run. No target module is imported, and no target dependency or
  configuration is installed or loaded.
- **Fail-closed results.** Anything that prevents complete evidence, such as
  an unreadable or oversized file, a symlink, a decoding error, a missing tool,
  an abnormal tool exit, malformed tool output, a finding outside the audited
  file set, or a Git read failure, makes the run INCOMPLETE (exit 2). A
  blocking finding always makes it FAIL (exit 1).
- **Bounded input.** Files are limited to 1 MB each. Engine snapshots are
  limited to 32 MB and 4,000 files. Dependency inventories are limited to
  128 KB and 500 packages, and graph policies to 64 KB.
- **No secret leakage through reports.** Findings never copy source lines,
  credential values or raw tool messages. Text and JSON output escape non-ASCII
  characters and control sequences.
- **Explicit opt-in for anything external.** Engines, online advisory lookups
  and architecture policies run only when requested. An audited project cannot
  register rules, engines, plugins or configuration.

## Trust assumptions

You must trust:

- The harness installation, its Python interpreter and environment, and the
  installed verification tools with their dependencies (only top-level tool
  versions are pinned).
- The `git` executable on `PATH` and the repository-local Git metadata in Git
  mode. Global and system configuration, `GIT_*` variables and fsmonitor are
  ignored, but a malicious `.git` directory is out of scope.
- The graph policy file. Keep it outside the audited checkout or load it from
  a protected ref.
- That the audited directory is stable during the run. Concurrent changes can
  defeat path and symlink checks; use a read-only checkout.

`--git-trust-owner` turns off Git's ownership check for the audited root only.
Use it only for a checkout you already trust, typically one created by your
own CI job inside a container.

`--dependency-lock` sends package names and versions to the PyPI advisory
service.

## What the harness does not do

- **No sandboxing.** External tools run as normal local processes with a
  timeout and a combined stdout/stderr capture limit, but without OS-level
  isolation or an operating-system memory limit. Parsing
  hostile input can still consume CPU and memory: run the harness in a
  resource-limited, isolated job for untrusted input.
- **No semantic analysis.** Rules are syntactic heuristics without data-flow
  or full symbol resolution. Dynamic calls, indirect data flow, obfuscated
  secrets and many other defects can be missed, and legitimate code can be
  flagged.
- **No test execution, coverage or behavioral proof.** `--require-tests` and
  the test-quality rules only look at file names and syntax.
- **Partial dependency coverage.** Advisory checks cover only the packages you
  list, at the versions you list. Unknown vulnerabilities are not detected.
- **Python only.** Other languages, notebooks and non-Python files that
  changed (CI workflows, configuration) are not audited.

## Deploying as a gate for untrusted changes

The workflow in this repository only tests the harness itself. To gate
untrusted pull requests, follow the CI guidance in
[usage](usage.md#running-in-ci): use a pinned harness release, a separate
read-only job without secrets, a protected policy and workflow, a trusted base
SHA, and the CLI exit code as the gate.

## Reporting a vulnerability

Please do not open a public issue for a security problem in the harness itself.
Report it privately as described in [SECURITY.md](../SECURITY.md).

## Future dynamic execution

The separate sandbox planner is deliberately non-executing. Its output
specifies required controls but does not verify their enforcement. Read the
[threat model](sandbox-threat-model.md) before implementing or enabling any
runtime adapter. The current static audit trust boundary is unchanged.

## Composite action hardening

Each action invocation creates separate private installation and report
directories under the trusted Linux runner's `RUNNER_TEMP`. Report names are
restricted to basenames. Audit invocation uses Python isolated mode and a
minimal environment; invalid options and missing output cannot produce a
PASS. The action installs from its own trusted ref with pip configuration
disabled and an explicit PyPI index. External workflow actions are pinned
to full commit SHAs. These controls do not protect against an already
compromised runner, trusted workflow or dependency, or a concurrent attacker
with the same OS identity. They are not an OS sandbox. Transitive packages
and build dependencies still require reproducible hash locking and review.

## Local verification process bounds

Registered Python verification and advisory tools run with isolated Python,
a fresh temporary home and a small explicit environment. The runner does
not inherit application credentials, Python paths, proxies, custom package
indexes or custom certificate settings. Combined stdout and stderr are
limited to 8 MiB by default; stderr is discarded, and overflow, timeout,
read failure or invalid UTF-8 stdout aborts evidence rather than truncating
it. The default deadlines remain 60 seconds for static tools and 120 seconds
for advisory lookups. The runner kills and reaps its direct child on failure
when possible. It does not enforce CPU/RAM quotas, constrain tool-created
files or guarantee descendant termination; a descendant retaining a pipe can
leave a daemon reader until the pipe closes. Git and Docker use separate
adapters, and the Git output capture is not yet bounded. The interpreter,
tools, host system directory and temporary directory remain trusted. Network
advisories may fail closed on hosts that require a custom proxy or CA.

## Dependency lock candidate generation

The separate `Dependency lock candidates` workflow resolves the exact
verification extra roots into wheel-only CPython 3.11/3.12/3.13 Linux x86_64
candidates, using pip installation report v1. The generator validates
platform, exact root pins, canonical unique names, numeric versions, PyPI
wheel URLs and SHA-256 digests; it rejects direct and yanked artifacts.
The workflow tests each candidate in a fresh venv with `--require-hashes`,
`pip check` and tool version smoke tests. It uploads evidence only on success.
Generated candidates are not automatically committed. The first three locks
were adopted from successful PR #34 artifacts after comparing their archive
digests, exact roots, report wheel hashes and committed bytes. Repository CI
and release tests enforce those locks without an unlocked fallback. Advisory
exposure has not yet been checked live. Build dependencies, other platforms,
trusted pip/interpreter bootstrap, composite action and default local
installation paths are not yet locked. A hash verifies artifact identity, not the absence of vulnerabilities.

The committed lock grammar accepts only canonical numeric pins and one SHA-256
per line; direct pins must match pyproject.toml. Fresh virtual environments
prevent already-installed packages from bypassing hash checking. Local harness
installation uses `--no-deps` after locked installation. The lock includes pip
as a resolved verification dependency but the initial venv pip remains a
trusted bootstrap. The provenance document records the source artifacts.

## Build candidate trust boundary

The separate build candidate workflow runs only on trusted repository source,
not an audited target. It validates wheel-only hash lock candidates for a
fixed build-tool root profile and two clean installations on CPython 3.12
Linux x86_64. Each build explicitly produces a deterministic sdist by canonicalizing tar/gzip
timestamps, ownership and ordering while preserving regular-file bytes and
ordinary permissions. Unsupported member types, paths and metadata are rejected;
no members are extracted to disk. Original archives are retained separately.
The comparator reads the final distributions unchanged and retains any mismatch
as a failing comparison. Reproducibility
is limited to the tested source, resolved build tool set and runner platform;
it is not an attestation of package safety, a guarantee across hosts, or a
claim that arbitrary future commits build identically. Interpreter and pip
bootstrap, runner image, source metadata, PyPI and reviewed dependencies
remain trust assumptions. Candidate generation does not adopt new build locks automatically.
The initial reviewed build lock is enforced in the final release packaging
stage and its shared non-publishing CI self-test.

The release build helper exposes the exact compared final distributions only
after metadata, byte equality and installation smoke checks. It retains raw
sdists, lock bytes, commit identity and comparison evidence. The trusted
publisher configuration is unchanged. The initial Python and pip bootstrap,
editable test installation's build backend, composite action installation,
other platforms, live advisory checks and cross-host reproducibility are
still outside this guarantee.

## LLM advisory boundary (offline only)

The review contract aggregates exact allowlisted rule IDs, severities and
counts; it rejects incomplete evidence and validates advisory ordering only.
A narrow provider interface is disabled by default; only synthetic in-memory
providers are used in tests. No concrete provider or network transport is
implemented. Raw response bytes, nesting, JSON fields and semantic ordering
are checked; failures disclose no provider strings and never replace static
evidence. The byte bound is post-return, not a transport-level read limit.
Multi-provider review additionally requires explicit opt-in, unique local adapter
labels and distinct adapter objects, bounded sequential calls and individually
validated unanimous ordering. Disagreement and failures stop the sequence.
An injected monotonic clock limits accepted results and subsequent calls,
but cannot cancel synchronous I/O. Adapter labels are not model provenance;
consensus is not correctness, authorization or a static gate override.
The offline transport boundary revalidates canonical evidence against a
trusted exact digest/route/cap permit and reserves configured call/token/cost
maxima in a shared in-memory ledger before opening the injected transport.
The route label and permit do not authenticate the operator or destination.
Response chunks, EOF, size and deadlines are checked, but enforceable
network cancellation, pre-allocation limits, provider tokenization/costs,
protected approval provisioning and endpoint/credential binding remain
prerequisites for live transport.
Aggregate metadata may still be sensitive. Any future transmission requires explicit approval and protected
configuration. The deterministic verdict remains authoritative. See
[LLM review model](llm-review-model.md).
