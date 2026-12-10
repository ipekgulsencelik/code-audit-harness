# Security model

CodeAudit Harness is a review gate for code you have not reviewed yet,
including code written by AI agents. It is designed to fail safely when the
code under review is hostile. It is **not** a sandbox or a security boundary,
and a PASS is not a security certification.

## What the harness guarantees

- **Target code is never executed** by the `codeaudit` audit (see
  [opt-in dynamic execution](#opt-in-dynamic-execution) for the separate runner). Source is parsed with `ast.parse` and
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
  timeout, but without OS-level isolation or memory and output limits. Parsing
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

## Opt-in dynamic execution

The `codeaudit` audit never runs target code; everything above still holds
for it. The separate, opt-in `codeaudit-sandbox-run` command does run a
project's tests, only inside a Docker container with no network, a read-only
root and read-only Python-only snapshot, a non-root user, all capabilities
dropped, and hard CPU, memory, PID, time and output limits. It checks the
container's configuration before starting it and returns INCOMPLETE when
Docker is missing or any control, limit or cleanup cannot be confirmed. It
never falls back to the host. Its pass/fail comes from code under review and
is not part of any audit verdict. Containers share the host kernel: use a
disposable VM worker without credentials for hostile input. Read the
[threat model](sandbox-threat-model.md) before enabling it.
