# CodeAudit Harness — v0.1.0

Deterministic static audit gate for Python code, including AI-generated changes.
The audit never imports or executes target code. It parses and compiles ASTs for
syntax validation, without executing compiled bytecode.

## Quick start (Python 3.11+)

With uv:

```sh
uv venv
uv pip install -e .
uv run --no-sync codeaudit /path/to/project --require-tests --fail-on high
```

Or with Python and pip:

```sh
python -m pip install -e .
python -m codeaudit /path/to/project --require-tests --format json
python -m unittest discover -s tests -v
```

Windows example: `python -m codeaudit "C:\Users\YourName\project" --format json`.
Install the harness itself from trusted source; do not install the target project
for a static audit. Runtime dependencies: Python standard library only.

## Policy

| Exit code | Meaning |
| --- | --- |
| 0 | PASS: no findings at or above the severity threshold, no scan errors |
| 1 | FAIL: at least one finding at or above the threshold |
| 2 | INCOMPLETE: some input could not be analyzed or no Python files found |

`--fail-on low|medium|high|critical` defaults to high. `--require-tests` adds a
high finding if no conventionally named test file (`test_*.py`, `*_test.py`)
was scanned. It does not execute tests or verify coverage, validity, or quality.

Risk score = min(100, sum of per-finding weights): low 5, medium 15, high 35,
critical 70. No current rule is critical. Score is an uncalibrated triage
heuristic, not a probability, and is independent of the exit policy.

## Phase 2: committed Git changes and SARIF

```sh
codeaudit . --git-base origin/main --format json
codeaudit . --git-base origin/main --format sarif > audit.sarif
codeaudit . --format sarif > full-audit.sarif
```

Git mode compares the exact base commit/ref to committed HEAD (not merge-base).
Use an independently trusted base SHA in CI. It reads added/modified Python
blobs directly from the object database, including changes in normally excluded
directories. It ignores uncommitted changes and does not analyze deleted files.
No changed Python blobs is INCOMPLETE (exit 2), not a successful full audit.
The report records scope, base and head SHA. Risk only covers the selected scope.
`--require-tests` is incompatible with Git mode; run the full directory audit
separately. Git mode requires a locally available Git executable, trusted Git
metadata/configuration, and both snapshots present locally; use full history
where needed. It does not establish a sandbox and has no global memory limit.
Do not run on untrusted .git directories or use an attacker-controlled PATH.
SARIF 2.1.0 output carries rule IDs, locations, status and scan-error notifications.
A SARIF file alone does not enforce policy: preserve the CLI exit code in CI.
No external tools, remote upload, or GitHub code scanning setup is enabled here.

## Phase 2B: independent verification engines

Install the optional trusted tool versions in the harness environment, not in
the target project:

```sh
uv pip install -e ".[verification]"
codeaudit /path/to/project --engine ruff --engine bandit --fail-on high --format json
```

Ruff checks a fixed E4/E7/E9/F rule selection (undefined names and E9 findings
are high, other findings medium); Bandit supplies its own severity.
Both ignore inline suppression markers. The built-in scan and selected tools
analyze the same temporary Python-only copy (32 MB / 4,000 files maximum).
Target configuration and non-Python files are not copied. External tools are
opt-in and run with an isolated Python interpreter, fixed argument vectors,
60-second per-tool timeout, and no target dependency installation. Missing
tools, invalid evidence, scan errors and unexpected exit codes are INCOMPLETE.
Raw diagnostics and source lines are intentionally omitted; rule IDs identify
the corresponding upstream documentation.

This is not OS-level sandboxing. Trust the installed tools and their
dependencies, interpreter, environment, and stable input directory. There is
no hard subprocess memory/output limit. Tool discovery and exclusions can
differ from the built-in scan; engine status means successful invocation, not
proof of full coverage. External engines are directory-mode only. Locked transitive dependencies and a hardened execution boundary remain follow-up work.

## Phase 2B.2: type checks and dependency advisory inventory

```sh
codeaudit . --engine mypy --format json
codeaudit . --engine ruff --engine bandit --engine mypy --dependency-lock requirements-audit.txt --format sarif
```

Mypy runs with trusted fixed arguments, no project config or installed
third-party type packages, and checks untyped function bodies. Missing
third-party stubs can create findings; inline type ignores and Any can hide
errors. Type checking is not a complete hallucination detector.

The explicit dependency-lock option performs an online PyPI advisory lookup:
package names and versions are sent to the service. Only flat UTF-8 inventories
with exact numeric pins (e.g. `requests==2.32.5`), blank lines and full-line
comments are accepted. No URLs, includes, markers, options, duplicate packages,
extras or version ranges. No pip resolution or target installation. Every
listed package must appear with its exact version in returned evidence.
Known advisories are conservatively high severity (not CVSS ratings).
Unavailable tools, malformed inventory, missing packages or failed lookup
produce INCOMPLETE. Supply a complete transitive inventory yourself; this is
not a lockfile generator, and cannot guarantee dependency completeness or
absence of unknown vulnerabilities. Online advisory lookup is mocked in
unit tests; CI exercises actual mypy but does not query live PyPI advisories.
Both additions are directory-mode only.

## Phase 2C: opt-in design and test-quality checks

```sh
codeaudit . --design-checks --fail-on medium --format json
codeaudit . --git-base origin/main --design-checks --format sarif
```

The checks also apply to the built-in analysis of the external-engine snapshot.
They use fixed, conventional layer names and AST heuristics:

| Rule | Severity | Heuristic |
| --- | --- | --- |
| ARC001 | high | Domain/application imports an outer conventional layer; domain imports selected frameworks |
| DES001 | medium | Estimated cyclomatic complexity greater than 10 |
| DES002 | medium | Function spans more than 80 source lines |
| TST001 | medium | Certain literal assertions are always true |
| TST002 | high | Test function contains only placeholders or literal returns |

These are review signals, not proof of SOLID compliance or test adequacy.
Layer names can be coincidental, and dynamic imports, alternate layouts, test
helpers, fake mocks, unreachable checks and semantic hallucinations may escape
detection. Test checks do not execute tests. Thresholds are fixed in this
iteration; custom layer policies, graph-based checks, mutation testing and
semantic API validation are follow-ups.

## Phase 2C.2: trusted architecture policy and local module graph

```sh
codeaudit /path/to/project --graph-policy /trusted/policy.json --fail-on medium --format sarif
```

See `examples/architecture-policy.json`. The explicit JSON policy declares a
single top-level package, a relative source root, and forbidden dotted module
prefix pairs. Keep it outside the audited checkout or retrieve it from a
trusted protected ref. It is never automatically discovered in target code.

| Rule | Severity | Evidence |
| --- | --- | --- |
| ARC002 | high | Explicit import violates a forbidden prefix pair |
| ARC003 | medium | Strongly connected component of the static import graph |
| MOD001 | high | Explicit local module path missing from the declared package or invalid relative import |

The graph and built-in checks share a temporary Python-only snapshot. Syntax
or indexing failures and invalid policies are INCOMPLETE. Graph mode is
directory-only, and can be combined with external engines. This is a limited
local-import consistency check, not a general AI hallucination detector.
It does not resolve third-party APIs, dynamic imports, attributes, compiled
extensions or custom import hooks. Conditional and type-only imports can
produce cycles that are harmless at runtime. Package initialization edges
are approximate; self edges are ignored. The declared source root and package
must match the project's actual layout.

## Phase 2D.1: engine contracts and dependency inversion

The external static verification path now uses immutable domain models,
`AuditContext`, small structural `AuditEngine` and `ProcessRunner` protocols,
an application-level engine registry and orchestrator, and concrete tool
strategies wired by `bootstrap.py`. Snapshot creation and local process
execution live in separate infrastructure modules. Existing CLI options
and the original `codeaudit.models` import path remain supported.

To extend the pipeline, implement the engine contract and supply a registry
to `verify(..., registry=...)`. The application orchestrator does not need
to know which tool is used. The default registry is intentionally explicit;
untrusted projects cannot register plugins. Contract tests exercise
substitution, malformed evidence, fail-closed errors and basic import boundaries.

This is an incremental refactor of static verification, not a completed Clean
Architecture migration. Directory/Git scanning, dependency auditing, policy
loading and CLI composition remain follow-up work. Local process execution
is not sandboxing.

## Phase 2D.2: application use case and presentation boundary

`AuditRequest` validates mode combinations independently of CLI parsing.
`AuditService` dispatches directory/Git audits and optional dependency
lookup through narrow injected ports. The CLI translates arguments into
a request and renders the returned report; it no longer controls scan
sequencing. The composition root wires default adapters, and report
formatters have a separate presentation module. Existing CLI flags and
exit codes remain unchanged. Nine regression tests exercise routing,
validation, incomplete results, injected CLI service and report rendering.

The concrete adapters still delegate to the existing legacy scanning
functions. Their process and filesystem dependencies, rule strategies and
full architecture enforcement remain follow-up work. This step is not an
OS sandbox or complete Clean Architecture migration.

## Phase 2D.3: extensible AST rule strategies

Built-in source rules now live in the domain layer. Each independent
strategy implements `RuleStrategy.evaluate(context)`. The shared analyzer
parses once, resolves import aliases once, and aggregates deterministic
findings. Existing rule IDs, severities, design opt-in and CLI behavior
remain unchanged. Trusted Python callers may extend the default rules via
`analyze(source, path, extra_strategies=(custom_rule,))` without modifying
the analyzer. The target project cannot register executable plugins.

Nine new regression and architecture tests cover strategy substitution,
compatibility, deduplication and inward import boundaries. The existing CI
unit-test step enforces these static boundaries. The checks cover imports
in migrated domain/application modules; they do not prove all SOLID
principles or prevent arbitrary dynamic imports. Git and dependency
process adapters still need further migration.

## Phase 2D.4: Git and dependency infrastructure ports

Committed Git comparison now depends on the `GitSnapshotReader` protocol;
the concrete Git reader lives in infrastructure. The application reads blob
sizes before contents and preserves committed-snapshot semantics. Dependency
advisory aggregation uses injected inventory and advisory callables; pip-audit
uses the existing process runner with a 120-second timeout. Legacy public
functions and CLI flags remain available. Seven additional tests use fake
readers and runners to exercise failure paths without a live advisory query.

The Git adapter still uses a trusted local subprocess, and directory reading
is not yet fully separated into a source provider. This refactor is not a
sandbox. A live dependency advisory lookup and final architecture review
remain pending.

## Phase 2D.5: source provider boundary

Directory source discovery is implemented by `FilesystemSourceProvider`.
The application-level `audit_sources` function consumes typed source/error
records without walking the filesystem. The existing `scan` facade also
accepts an injected provider. Snapshot creation reuses the same filesystem
selection, size and symlink policies. Snapshot mode retains its aggregate
limits and rejects incomplete input; directory mode retains partial findings
and fails closed. Nine source/provider tests and one stricter architecture
test extend the regression suite.

The inner-layer import test uses an explicit standard-library allowlist.
This guards static imports, not arbitrary dynamic behavior. Stable directory
trees and trusted provider implementations are still required; filesystem
race protection and OS-level isolation are not provided. The final
architecture review and live advisory verification remain follow-up work.

## Phase 2D.6: architecture acceptance

The self-audit CI gate now runs the built-in design checks plus an explicit
repository architecture policy (`config/self-architecture.json`). It rejects
high-severity findings, incomplete evidence, and static module cycles even
when the cycle severity is medium. The SARIF artifact is uploaded on failure
as well as success. The tool registry no longer imports the composition root.

```sh
codeaudit . --require-tests --design-checks --graph-policy config/self-architecture.json --fail-on high --format sarif > audit.sarif
python scripts/check_self_audit.py audit.sarif
```

The architecture guard is a static regression gate, not a formal proof of
SOLID. Core contracts and adapters are separated; legacy top-level facades
remain to preserve imports. Remaining technical debt includes graph policy
and graph I/O separation, strict whole-project type checking, complete
external tool self-audit, locked transitive dependencies, live advisory
verification, resource limits and isolated dynamic execution. Do not treat
a passing static audit as production readiness. Protect the CI workflow,
policy and test files through repository review controls.

## Rules

| Rule | Severity | Detection |
| --- | --- | --- |
| SEC001 | high | eval / exec |
| SEC002 | high | os.system or selected subprocess functions with literal shell=True |
| SEC003 | high | pickle/dill and unsafe YAML deserialization APIs |
| SEC004 | high | selected TLS bypass calls |
| SEC005 | high | credential-like identifiers assigned string literals |
| SEC006 | high | direct interpolated query passed to execute-like methods |
| REL001 | medium | broad exception handlers that contain only pass / ellipsis |
| REL002 | medium | assert outside conventionally named test files |
| PY001 | high | parser or compiler syntax errors |
| QA001 | high | optional test-file presence check |

Reports contain relative file paths, line numbers, rule IDs, remediation and
severity. Credential values and source lines are not copied into findings.
Review reports before external publication; paths themselves can be sensitive.

## Try a deliberately unsafe sample

Copy the example text into a temporary directory as `sample.py` (do not run it):

```sh
mkdir audit-demo
cp examples/unsafe_example.py.txt audit-demo/sample.py
python -m codeaudit audit-demo --format json
```

Expected: four high findings, risk score 100, exit code 1. On Windows use
`Copy-Item examples/unsafe_example.py.txt audit-demo/sample.py` in PowerShell.

## Design

- `models.py`: immutable findings, report and policy evaluation.
- `rules.py`: AST rules and import alias heuristics.
- `scanner.py`: directory traversal, size limit, encoding detection, aggregation.
- `cli.py`: CLI and text/JSON output.
- `.github/workflows/ci.yml`: self-tests and self-audit across Python 3.11–3.13.

The supplied workflow is for the harness repository, not a hardened gate for
untrusted PRs. For external projects, install a trusted, pinned release in a
separate job, check out the target separately, use read-only permissions and
no secrets, and protect the policy and workflow from PR modifications. Do not
run untrusted tests or package installation in a privileged workflow.

## Limitations and threat model

This is a prototype, not a production security boundary. It scans Python files
only, with fixed excluded directory names (virtual environments, caches, build
outputs, node_modules, .git). It rejects oversized (>1 MB) and symlinked Python
files, and reports non-excluded symlink directories as incomplete. It does not
follow directory symlinks. Use a read-only, stable checkout; concurrent file
mutation can undermine path checks. AST parsing and compilation can consume
resources; run in a resource-limited isolated process for hostile inputs.

Rules are heuristics, not a full data-flow or symbol-resolution engine. Import
aliases are collected without lexical-scope tracking. Dynamic calls, hidden
credentials, indirect SQL construction and many other defects may be missed;
legitimate uses can be flagged. Findings on the same line with the same rule
are deduplicated. No dependency CVE analysis, behavioral proof, LLM review,
coverage measurement, architecture enforcement or sandbox execution yet. PASS
means only that the implemented checks and selected threshold passed.

## Roadmap

1. Static core (this release).
2. Trusted Git diff auditing, baseline policy, external linters/type/security
   checks (Ruff, mypy, Bandit, dependency audit), SARIF evidence and CI gate.
3. Isolated test execution: no credentials, restricted network, limits,
   hidden acceptance cases, coverage and mutation testing.
4. Architecture checks, generated-code hallucination checks, independent
   reviewer with evidence-backed findings and false-positive adjudication.
5. Evaluation corpus, precision/recall, benchmark and regression dashboard.
6. Enterprise hardening: signed reports, RBAC, immutable policy and audit logs.
