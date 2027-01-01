# Architecture

CodeAudit Harness is organized in layers. Inner layers hold rules and
contracts and do no I/O. Outer layers own the filesystem, Git, subprocesses
and the CLI. Architecture tests in `tests/test_architecture_boundaries.py`
enforce that `domain` and `application` import only inward and from an
allowlist of standard-library modules. They also run the harness's own
module-graph check on its source tree: no import cycles, no forbidden edge
between layers, and no lazy imports in the composition root or its factory modules.

```text
cli.py ──► bootstrap.py (composition root)
  │              │
  │              ├─► composition/     role-specific factories
  │              │      ├─► infrastructure/   filesystem, Git, subprocess, snapshots
  │              │      └─► application/      use cases and orchestration
  │              └────────► application/
  │                            │
  └─► presentation/            └─► domain/  models, ports, rules, AST and design checks
```

## Packages

| Path | Responsibility |
| --- | --- |
| `domain/models.py` | Immutable `Finding` and `Report`, severity weights, risk score, exit-code policy and the single report order (`ordered`) |
| `domain/ports.py` | Structural contracts: `SourceProvider`, `AuditEngine`, `ProcessRunner`, `GitSnapshotReader`, `InventoryReader`, `AdvisoryLookup` |
| `domain/rule_catalog.py` | Rule IDs, severities, messages and remediation for built-in rules |
| `domain/ast_rules.py` | `RuleStrategy` protocol, the `@node_rule` registry that builds `DEFAULT_STRATEGIES`, built-in rule predicates and the shared `analyze_ast` analyzer |
| `domain/design_rules.py` | Opt-in design checks (`DESIGN_CHECKS`): layer, size and test-quality heuristics, each independent |
| `domain/semantic_rules.py` | Bounded Python evaluation-semantics review (INT003); direct mutable default expressions |
| `domain/data_flow.py` | Bounded consecutive local literal-store review (INT002); no general liveness inference |
| `domain/control_flow.py` | Bounded statement-suite reachability (INT001); pure AST, no model or target execution |
| `domain/graph_intelligence.py` | Optional cross-file fan-out review (INT004), reusing explicit local module graph edges |
| `domain/module_graph.py` | Graph policy model and validation, module indexing, import resolution and cycle detection over in-memory sources |
| `domain/review_evidence.py` | Offline metadata-only advisory request and response validation; no gate authority |
| `domain/review_ports.py` | Narrow single/timed provider protocols and raw response byte bound |
| `domain/review_budget.py` | Immutable call-count and time-budget policy for advisory consensus |
| `domain/review_egress.py` | Immutable operator permit, configured token caps, integer cost reservation and run limits |
| `domain/limits.py` | Shared size limits |
| `application/audit.py` | `AuditRequest` (all CLI options) with table-driven checks per mode; the narrow `DirectoryAuditRequest` and `GitAuditRequest` each adapter receives; and `AuditService`, which validates, splits the request and routes it |
| `application/directory_audit.py` | Chooses direct source or snapshot analysis from resolved audit options and injected services |
| `application/source_audit.py` | Validates typed source records from any `SourceProvider` and analyzes them; `analyze_bytes` is shared with Git mode |
| `application/git_audit.py` | Compares two committed trees through a `GitSnapshotReader` and reads bounded, regular blobs |
| `application/snapshot_audit.py` | Snapshot audit: built-in rules, selected engines and the module graph over one snapshot |
| `application/graph_audit.py` | Merges module-graph evidence into a report |
| `application/llm_review.py` | Opt-in advisory orchestration and shared trusted-request response validation |
| `application/multi_review.py` | Bounded sequential provider consensus with injected monotonic clock, individual validation and separate immutable outcome |
| `application/verification.py` | `EngineRegistry`, reserved evidence names and engine orchestration with evidence validation |
| `application/dependency_audit.py` | Merges advisory evidence into a report |
| `infrastructure/source_provider.py` | `FilesystemSourceProvider`: bounded, symlink-safe directory reading |
| `infrastructure/snapshot.py` | `temporary_snapshot`: Python-only temporary copy used by engines and the module graph; unreadable entries are skipped and replayed as errors |
| `infrastructure/review_response.py` | Bounded strict JSON decoding for advisory data |
| `infrastructure/review_quota.py` | Atomic run-local call/token/cost reservations; no refunds or persistence |
| `infrastructure/approval_replay_ledger.py` | [Explicit single-host approval claim storage](approval-replay-ledger.md) with transactional duplicate rejection; no execution authorization |
| `infrastructure/review_transport.py` | Opt-in canonical egress check and bounded stream reading over an injected transport; no actual network |
| `infrastructure/graph_policy.py` | Reads a trusted policy file |
| `infrastructure/approval_registry.py` | Validates exact registry bytes against an independently supplied SHA-256 pin; no execution or trust-anchor discovery |
| `infrastructure/git_reader.py` | `GitReader`: hardened `git` subprocess adapter |
| `infrastructure/process.py` | `LocalProcessRunner`: `python -I -m <tool>` with timeout and filtered environment |
| `infrastructure/static_tools.py` | Ruff, Bandit and mypy strategies and their output parsers |
| `infrastructure/advisories.py` | Pinned-inventory reader and pip-audit adapter |
| `infrastructure/audit_adapters.py` | Directory audit adapter: loads and checks the graph policy pin, invokes the injected directory pipeline and records policy evidence |
| `infrastructure/git_audit_adapter.py` | Git audit adapter: applies owner trust and injected reader to the Git use case |
| `infrastructure/dependency_audit_adapter.py` | Dependency audit adapter: connects the pinned inventory reader and advisory runner to the dependency use case |
| `presentation/formatters.py` | `FORMATTERS` registry: text, JSON and SARIF rendering |
| `presentation/sarif.py` | SARIF 2.1.0 serialization |
| `presentation/html_report.py` | Standalone and history-enabled HTML page layout, evidence, and controls |
| `presentation/html_summary_sections.py` | Full-report severity, SOLID, refactoring and technical debt summary composition |
| `composition/engines.py` | Trusted static-engine registration, fixed tool arguments and shared process runner |
| `composition/directory.py` | Factory for the source/snapshot directory pipeline and trusted policy loader |
| `composition/auxiliary.py` | Factories for Git-tree and pinned-inventory audits, independent of static verification engines |
| `bootstrap.py` | Composition root: assembles the audit service, selects the advisory process runner, exposes `default_registry` |
| `cli.py` | Argument parsing; turns options into an `AuditRequest` and renders the report |

There are no root-level compatibility modules any more. Import from the
layered packages, for example `codeaudit.domain.models` instead of
`codeaudit.models`. The [changelog](../CHANGELOG.md) lists the old paths and
their replacements.

## Audit flow

1. `cli.main` parses options and builds an `AuditRequest`.
2. `AuditService.execute` validates the request, splits it into the narrow
   request of the selected mode and picks an audit:
   - **Directory, built-in rules only:** `FilesystemSourceProvider` →
     `audit_sources` → `analyze_ast`.
   - **Directory with engines or a graph policy:** `audit_snapshot(root, options, ...)`
     takes immutable `SnapshotAuditOptions` (severity, test requirement,
     engines, design checks and the loaded graph policy). It asks the
     injected `SnapshotFactory` for a snapshot, reads it once, runs the
     built-in rules and each selected engine on it, then merges the
     module-graph findings. Files that could not be copied are reported as
     errors; the module graph needs every file and is then incomplete.
   - **Git:** `GitReader` lists both trees, and each changed Python blob goes
     through `analyze_bytes` → `analyze_ast`.
3. If `--dependency-lock` is set, advisory findings are merged in.
4. The `Report` decides the exit code, and a formatter renders it.

Every step fails closed. An adapter turns its failures into report errors and
an `incomplete` engine status instead of raising.

## Extension points

- **AST rules:** for a node-level built-in rule, add its `RULES` entry and a
  predicate decorated with `@node_rule("key")`; `DEFAULT_STRATEGIES` is built
  from those registrations. For anything else, implement
  `RuleStrategy.evaluate(context)` and pass it to
  `analyze_ast(source, path, strategies)`, or inject a different rule
  set (`RuleSet`) into the adapters in `composition/directory.py` and
  `composition/auxiliary.py`. See
  [adding a rule](adding-a-rule.md).
- **Design checks:** add a function yielding `(rule key, line)` to
  `DESIGN_CHECKS` in `domain/design_rules.py`.
- **Output formats:** add a renderer to `FORMATTERS` in
  `presentation/formatters.py`. The CLI offers every registered format.
- **Verification engines:** implement `AuditEngine` (`name` and
  `analyze(context)`) and register it in an `EngineRegistry`. Pass the registry
  to `audit_snapshot(root, options, snapshot_factory=..., registry=...)`
  or register it in `composition/engines.py`. Any exception an
  engine raises makes the run INCOMPLETE; it never crashes the audit.
- **Sources and Git:** pass a `SourceProvider` to `audit_sources(...)` or a
  `reader_factory` to `audit_git(...)`. Tests use in-memory fakes this way
  (see `tests/harness_helpers.py`).

Extensions are code supplied by a trusted caller. Audited projects can never
register plugins, rules or configuration.

## Known structural debt

- A new CLI option still needs a field on `AuditRequest`, a row in the mode
  constraint tables and a field on the narrow request of its mode. A new audit
  mode means a new narrow request, adapter protocol and branch in
  `AuditService`.

## Repository architecture gate

The explicit policy in `config/self-architecture.json` is shared by the
architecture unit test and the CLI self-audit. The composition factories are
outermost: application, domain, infrastructure, presentation and entry points
may not import them directly; the root alone selects them. CI rejects high-severity
findings, incomplete evidence, forbidden dependency edges and static import
cycles, even though cycles are normally medium severity.

```sh
codeaudit . --require-tests --design-checks --graph-policy config/self-architecture.json --fail-on high --format sarif > audit.sarif
python scripts/check_self_audit.py audit.sarif
```

This is a repository regression gate, not a general SARIF schema validator
or a formal SOLID proof. The policy, workflow and tests must be protected
through independent repository review. The multi-engine gate requires complete evidence from Ruff, Bandit and
Mypy and blocks high/critical findings. The documented FAIL-before-INCOMPLETE
exit-code priority remains unchanged.

## Dynamic verification (planning and inspection only)

**Current state:** no target code is ever executed, and nothing below is
wired into `bootstrap.py` or the `codeaudit` command. The static audit verdict
does not depend on any of it. CI-only fixed synthetic fixtures exercise selected
runtime controls, OOM and cooperative termination; they never execute audited source.

| Module | Phase | What it does |
| --- | --- | --- |
| `domain/sandbox.py` | 3.1 | Validated, immutable resource policy with digest-pinned images |
| `application/sandbox_plan.py`, `sandbox_cli.py` | 3.1 | Deterministic declarative plan, printed by the separate `codeaudit-sandbox-plan` command |
| `infrastructure/docker_plan.py` | 3.2A | Pure Docker `create` argv builder and image metadata validator; runs no process |
| `infrastructure/docker_transport.py` | 3.2B | Read-only, bounded `docker info` and `docker image inspect` over the local socket |
| `infrastructure/docker_preflight.py` | 3.2B | Reports daemon and image prerequisites from that evidence |
| `infrastructure/docker_lifecycle.py` | 3.2B | Stopped-probe contract; container creation and removal exist only as test fakes |

See the [sandbox threat model](sandbox-threat-model.md) before adding any
runtime adapter.

Phase 3.2C adds the internal `infrastructure/docker_stopped_probe.py` adapter for stopped-container lifecycle checks. It is not wired to the static audit or sandbox-plan CLI. The read-only inspector retains its separate command allowlist. No target execution is implemented.

### Lexical name resolution

`domain/alias_scopes.py` indexes AST nodes into shared lexical-scope maps.
`RuleContext.aliases_for(node)` exposes the appropriate view to predicates;
`RuleContext.aliases` is the module-scope view. No filesystem or execution
access is introduced. This is flow-insensitive and not full Python name or
symbol resolution; see [rule limitations](rules.md).

## Multi-engine self-audit gate

Each Python matrix job runs the existing blocking architecture gate first,
then audits the repository with Ruff, Bandit and Mypy on a Python-only
snapshot. The second run must contain complete evidence from all five
sources (builtin, module-graph, Ruff, Bandit and Mypy). The evidence checker
rejects incomplete runs, inconsistent CLI/SARIF verdicts, malformed findings
and missing engine statuses. A coherent FAIL verdict is retained in the artifact and fails CI via
`check_self_audit.py`. There are no finding suppressions or accepted
baselines. Medium and low findings remain visible. The first architecture gate remains blocking. Engine completion is
reported execution evidence, not proof of full rule coverage or a clean
repository. The advisory network lookup is not included.

```sh
codeaudit . --require-tests --design-checks --graph-policy config/self-architecture.json --engine ruff --engine bandit --engine mypy --fail-on high --format sarif > multi-engine-audit.sarif
code=$?
python scripts/check_engine_evidence.py multi-engine-audit.sarif "$code"
python scripts/check_self_audit.py multi-engine-audit.sarif
```

The local Python tool adapter uses bounded dual-stream capture with a small
queue, explicit deadlines and fresh temporary environment. No change to the
ProcessRunner port or static CLI is required. These are capture bounds, not
OS resource isolation; see the security model for remaining limitations.

## Real Docker stopped-probe integration

The non-publishing `Docker stopped-probe integration` workflow provisions a
fixed digest-pinned fixture on a GitHub-hosted disposable Linux runner. It calls
`verify_stopped_probe.py` against the existing internal stopped-probe adapter,
checks strict typed evidence, and stores the JSON result. No audited input is
mounted and no container starts. Fork PR jobs are excluded. The fixture
provisioning step is outside the harness's no-pull transport. This is a lifecycle
integration test, not verification of effective runtime isolation.

## Phase 3.3A — reported stopped isolation

`infrastructure/docker_isolation.py` is a pure configuration validator for
container inspect evidence. The concrete stopped probe validates identity,
state and the selected resource, privilege, mount and command configuration
before reporting success. Lifecycle failure categories remain fixed; cleanup
continues on validation failure. CI schema v2 requires configuration evidence
and cleanup, without claiming effective runtime isolation or execution.

## Phase 3.3B — fixed synthetic runtime integration

The CI-only runtime script specializes the private stopped probe for a single
constant Python fixture. The existing configuration validator checks the exact
expected command and all selected stopped controls before attachment. The
fixed program collects bounded kernel data; a separate pure validator checks
eight control groups. Clean exit, exact identity and cleanup are mandatory.
No generic runtime execution port or target input is exposed. The report does
not claim comprehensive runtime verification.

The fixed runtime evidence schema v2 adds a ninth, independent filesystem
behavior group: EROFS for exclusive creation in the root and snapshot mount,
and a successful create/read/delete round trip in /tmp. Mount observations
cannot substitute for behavior. This uses the same fixed-program lifecycle,
not a generic target execution interface.

The filesystem behavior fixture uses /var/tmp on the root mount and a fresh
synthetic workspace child with write/search DAC bits inside a private parent.
The bind mount remains recursive read-only. The report retains bounded
per-operation outcome categories so permission denial cannot be mistaken for
read-only filesystem enforcement.

Runtime evidence schema v3 adds an independent network behavior group. The
fixed fixture verifies two loopback-only interface inventories, a local UDP
round trip and ENETUNREACH for a fixed numeric external IPv4 route lookup
without sending a datagram. The host verifier requires exact typed outcomes
and retains only allowlisted diagnostics. Existing filesystem, privilege,
resource and cleanup checks remain mandatory.

Runtime evidence schema v4 adds CPU and PID behavior groups, independent of
the existing configured-limit observations. The fixed fixture checks exact
cgroup prerequisites, then uses bounded hashing and waiting-thread workloads.
The host requires positive throttling evidence, PID rejection at the fixed
limit and task-count recovery; it exposes only bounded numeric/boolean
outcomes. All previous controls and cleanup remain mandatory.

A separate CI-only OOM acceptance script specializes the private stopped
probe with an exact 128 MiB policy and fixed bounded memory fixture. The host
requires Docker wait exit 137 and matching inspected OOMKilled exit state,
then non-force removal and verified absence. Its separate evidence schema v1
complements rather than replaces runtime schema v4's twelve control groups.
No generic workload or input interface is exposed.

The separate fixed timeout probe uses a shorter bounded transport deadline
for Docker wait, then validates exact owned running state before explicit
SIGTERM stop and requires the fixture-specific exited state. Removal checks
owned inactive state before non-force cleanup and absence verification.
The evidence schema v1 complements runtime and OOM evidence; it is not a
generic timeout or process-tree cancellation interface.

## Phase 3.4A — isolated test contracts

`domain/isolated_tests.py` defines immutable request/evidence types,
execution outcomes, report consistency statuses and the reserved
`IsolatedTestRunner` protocol. `application/isolated_test_evidence.py`
checks exact request binding, outcome, safety flag types, bounded case
accounting and normalized exit code. The domain and application remain
I/O-free and inward-dependent. There is no concrete implementation of the
runner protocol, no composition-root wiring and no target execution.
A consistent reported verdict is not runtime authorization or the static
quality gate. Independent host evidence and authenticated test inventory
are future prerequisites.

## Phase 3.4B — bundle integrity

`domain/isolated_bundle.py` validates separate immutable bounded source and suite inventories. `application/bundle_integrity.py` uses only standard-library SHA-256 to hash the versioned domain-separated, length-framed, sorted inventory and compare it to an isolated test request. The architecture allowlist adds hashlib for pure hashing only. No filesystem, Docker or execution imports enter the core; the static snapshot implementation remains unchanged. The suite inventory is declared, not discovered. Authenticated provenance, safe materialization and independent per-case result collection are future stages.

### Phase 3.4B.2 — bundle materialization adapter

`infrastructure/bundle_materialization.py` owns Linux filesystem I/O and private temporary directory lifetimes. It depends inward on the bundle domain records and pure request-binding assessor. `prepare_bundles` validates the request before creating the staging tree, writes exact bytes into separate target and suite directories and verifies the complete inventory before yielding. `verify_prepared` uses descriptor-relative no-follow reads and exact metadata/content checks before recomputing the digests. No change to the existing static snapshot, runner protocol, composition root or CLI. This is preparation only, not a runtime mount or authenticated execution authorization.

### Phase 3.4B.3 — pinned run approval

`infrastructure/run_approval_manifest.py` verifies bounded raw JSON bytes against a mandatory external protected digest before strict decoding and request construction. `application/run_approval.py` compares that independently approved request with the complete candidate and actual target/suite bundle digests. The result distinguishes a content approval match from execution authorization, runtime verification and the static quality gate; the latter flags are always false by construction. The pure application assessor has no I/O and depends inward on the existing bundle contract. No CLI, concrete runner or pin provisioning mechanism is wired. Authentication of approvers and safe runtime handoff remain future prerequisites.


## Non-consuming isolated preparation observation

See [Phase 3.4C.1](isolated-preflight.md): a library-only registered-approval,
private-staging and read-only prerequisite dry run with cleanup verification.
It returns no mount path, consumes no approval and grants no runtime authority.
