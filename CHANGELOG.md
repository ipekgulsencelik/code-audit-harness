# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/) from 0.2.0 on. While the
version is below 1.0, a minor release may contain breaking changes; they are
marked **Breaking**.

## [Unreleased]

## [0.3.0] - 2027-01-02

### Release preparation and architecture review

- Preserve the public static-audit CLI and verdict semantics while separating
  directory, Git and dependency audit adapters, role-specific composition
  factories, report summaries and other independent responsibilities.
  Reduce observed design, debt and direct import fan-out findings without
  suppressions or lower gate thresholds; extend the graph policy to protect
  the new composition layer.
- PR #156's merged revision passed the full configured static self-audit
  with zero findings across 208 Python files, and the full 1,227-test
  local regression run (1,224 passed, 3 skipped). Its hosted Python
  3.11–3.13, multi-engine, action, locked packaging and fixed Docker fixture
  checks passed. See the [release readiness record](docs/release-readiness.md)
  for the exact baseline and limitations.
- The older implementation entries below preserve the evidence and
  pending-review descriptions recorded when each change was proposed.
  They are not the current release checklist. The v0.3.0 GitHub release
  and PyPI publication are verified; see the
  [publication record](docs/release-readiness.md#verified-publication).

### Trusted architecture policy pinning

- Add optional exact-byte SHA-256 verification for an explicit trusted graph
  policy in directory CLI and composite action runs. Unverified requested
  pins fail closed before scanning or dependency advisory lookup; reject
  duplicate JSON keys. Show the loaded digest and pin verification status in
  text, JSON, SARIF and HTML, and separate history by policy digest and pin
  status. The pin must come from independently protected configuration; it
  is not a digital signature or a passing audit verdict.

### Test Intelligence — TST005

- Extend opt-in self-comparison detection to seven collection and text methods and the named `expr` form of `self.assertTrue`. Keep computed operands and ambiguous argument shapes out of scope.

### Test Intelligence — labeled regression benchmark

- Add a separate 500-case synthetic benchmark for TST001–TST010: 50 named flagged/control pairs and 100 four-way mixed-rule groups. Expose the suite through the existing repeatable JSON evaluator, per-rule/micro scores, exact group counts, corpus digest and baseline comparison; verify labels and opt-in behavior in the regression suite and publish CI evidence. Keep core/full corpora and the production gate unchanged. This is not independently adjudicated or real-world accuracy evidence.

### Test Intelligence — literal-masked Boolean assertions

- Add opt-in medium-severity TST010 for direct positive OR checks with a truthy literal, negative AND checks with a falsey literal, and a single outer not that reverses the required truth. Support bare asserts and conventional unittest truth-check calls; preserve meaningful alternatives and avoid deeper Boolean inference. No default gate or execution change.

### Test Intelligence — nonempty container truth checks

- Add opt-in medium-severity TST009 for bare assertions and direct unittest assertTrue calls that truth-check guaranteed nonempty tuple, list, set or dictionary literals. Require at least one explicit element or key; exclude unpack-only containers, computed containers and independent comparisons. No default gate or execution change.

### Test Intelligence — swallowed assertion failures

- Add opt-in medium-severity TST008 for direct checks in a simple top-level try whose sole explicit AssertionError handler silently passes or returns. Keep broader catches, expected-exception operations and complex handlers outside this heuristic. No default gate or execution change.

### Test Intelligence — early return verification

- Add opt-in medium-severity TST007 for a simple early-return guard that may bypass all recognized later assertions. Preserve explicit skips, prior checks, the narrower conditional-return scope and recognized early-success/failure contracts. No default gate change or runtime inference.

### Test Intelligence — conditional verification

- Add opt-in medium-severity TST006 for a terminal conditional which may bypass all recognized assertions after simple local setup. Require a narrow syntactic guard and direct checks; preserve explicit alternatives and document limitations. No default gate change or runtime inference.

### Test Intelligence — independent expectations

- Add opt-in medium-severity TST005 for direct assertions that compare the same name or dotted attribute reference. Recognize selected unittest methods, preserve TST001 literal handling, and avoid computed operands. Document intentional reflexivity and dynamic comparison limitations. No default gate or runtime execution change.

### LLM-assisted review — offline permit and transport reservation

- Base PR #69 head 98bcb88 passed all seven workflows, 747 regression tests and the gate (155 files); Codex reported no findings. Add exact canonical egress revalidation, trusted digest/route/token-cap permit, atomic run quota with conservative integer micro-US dollar reservations, and bounded context-managed response reads with deadline and EOF checks. Twenty-three offline regression tests including concurrent reservations and a shared multi-provider quota. No concrete provider/endpoint, credentials, network I/O, forced cancellation, persistent approval, actual billing measurement, CLI or gate changes. Fresh CI/review pending.

### LLM-assisted review — offline multi-provider consensus

- Base PR #68 head bfcc9d5 passed all seven workflows, 729 regression tests and the gate (152 files); Codex reported no findings. Add a timed provider port, bounded immutable request budget, injected monotonic clock, sequential unanimous advisory consensus and eighteen offline regression tests. Reuse single-provider response validation. Reject disagreement, malformed responses, failures, clock anomalies and late results without returning an advisory order or changing the static report. No live provider, forced cancellation, token/cost accounting, network transport, CLI or gate changes. Fresh CI/review pending.

### LLM-assisted review — provider-neutral boundary

- Base PR #67 head e0cd14d passed all seven workflows, 713 regression tests and the gate (148 files). Add an opt-in provider protocol, separate advisory status, 8 KiB response bound, strict UTF-8/JSON with duplicate-key and nesting rejection, and sixteen offline regression tests. Incomplete recorded engine statuses also prevent provider calls. No live provider, credentials, network transport, CLI or gate changes. Fresh CI/review pending.

### LLM-assisted review — offline contract

- Initial head b3a7d66: all 713 regression tests passed, but both Harness self-test workflows failed the multi-engine gate on one MYPY-var-annotated finding in the heterogeneous malformed-response test fixture (SARIF at tests/test_review_evidence.py:112). Explicitly type the invalid-response cases as tuple[object, ...], preserving every negative case and gate threshold. Fresh CI pending.

- Base PR #66 head 2363737 passed all seven workflows, 699 regression tests and the gate (146 files); Codex reported no findings. Add metadata-only aggregate review request and strict severity-preserving advisory response validation, content digest and fourteen regression tests. No source/path transmission, provider, CLI integration, autonomous edits or gate changes. Fresh CI pending.

### Code Intelligence — deterministic foundation

- Head c4a058c passed all seven workflows, 688 regression tests and the gate (144 files); Codex reported no findings. Add low-severity INT004 for direct local import fan-out of at least eight edges, requiring both graph policy and design checks, reusing the existing graph and snapshot evidence. Eleven regression tests and docs. No model, runtime import, default graph or gate change. Fresh CI pending.

- Head d0abf9c passed all seven workflows, 675 regression tests and the gate (142 files); Codex reported no findings. Add opt-in medium-severity INT003 for direct mutable literal and comprehension defaults, numeric-only remediation, thirteen tests, independent strategy and docs. No name/call inference, automatic edits, model calls or gate change. Fresh CI pending.

- Head e282bb5 passed all seven workflows, 661 regression tests and the gate (140 files); Codex reported no findings and the prior P1 thread was resolved. Add opt-in low-severity INT002 for consecutive literal overwrites in direct function bodies, fourteen tests, independent strategy and docs. No generalized liveness inference, model calls, runtime execution or gate change. Fresh CI pending.

- Initial head df9ec9d: five workflows passed; both Harness self-tests failed on three existing no-execution fixtures that now correctly produce INT001. Update exact expected findings, preserving their top-level raise sentinels and existing SOL007/SOL008/REL002 checks. No rule suppression or threshold change. Fresh CI pending.

- Base PR #65 head 3de7f01 passed all seven workflows, 648 tests and the gate (138 files); Codex reported no findings. Add opt-in medium-severity INT001 for unreachable suffixes after direct terminators in independent statement suites. Thirteen tests, strategy composition and docs. No model calls, execution, inferred compound termination or default gate change. Fresh CI pending.

### Technical debt review signals

- Head 6ed140e passed all seven workflows, 640 regression tests and the gate (135 files); Codex reported no findings. Share exact design-rule categories between file priorities and a new technical debt observation table. Show current and comparable new/unchanged/no-longer-observed occurrences, N/A otherwise, with eight regression tests. No storage/schema/quality-gate changes or cost estimate. Fresh CI pending.

### Refactoring review priorities

- Head e8aff66 passed all seven workflows, 632 regression tests and the gate (132 files); Codex reported no findings. Add a bounded HTML review queue grouped by file with severity-lexicographic ordering and exact design rule IDs, shared safe HTML text rendering, eight tests and explicit partial/zero semantics. No effort estimate, overall security ranking, automatic edits or verdict change. Fresh CI pending.

### SOLID dashboard — observed findings

- Head 31c4f71 passed all seven workflows, 624 tests and the gate (130 files); Codex reported no findings. Add script-free SOLID principle/severity count table to HTML reports and history dashboards, exact rule mapping, explicit zero/partial-evidence semantics, eight regression tests including real CLI output. No compliance percentage, coverage inference or verdict/JSON changes. Fresh CI pending.

### Advanced SOLID analysis — Dependency Inversion review

- Head bc26949 passed all seven workflows, 611 tests and the gate (128 files); Codex reported no findings. Add opt-in SOL010 for explicit calls to selected infrastructure client factories in conventional inner layers, reusing lexical import bindings. Thirteen tests, independent strategy composition and docs. No target import, runtime execution or dependency guard change. Fresh CI pending.

### Advanced SOLID analysis — Open/Closed review

- Head bb61d18 passed all seven workflows, 599 regression tests and the gate (126 files); Codex reported no findings. Add low-severity opt-in SOL009 for uniform explicit type-dispatch chains with at least three distinct simple type names, numeric-only guidance, twelve tests and independent strategy composition. Static review signal, not an OCP proof. Fresh CI pending.

### Advanced SOLID analysis — local override contracts

- Head 1d02485 passed all seven workflows, 587 regression tests and the gate (126 files); Codex reported no findings. Add opt-in SOL008 for builtin return annotation covariance using the shared model in reverse variance direction, twelve tests and updated strategy composition. Unknown annotations skipped; no runtime return inference. Fresh CI pending.

- Head f384108 passed all seven workflows, 575 regression tests and the gate (124 files); Codex reported no findings. Add opt-in SOL007 for narrow recognized builtin parameter annotations with explicit numeric-tower compatibility, numeric-only remediation, twelve tests and strategy composition. Unknown or changed layouts are skipped; no runtime type resolution or full LSP proof. Fresh CI pending.

- Head 2d1bca5 passed all seven workflows, 563 tests and the quality gate (124 files); Codex reported no findings. Add low-severity opt-in SOL006 for increased required positional-only arity or simultaneous growth of required positional and total arity. Twelve regression tests, strategy composition and docs; no full call-binding or behavioral proof. Fresh CI pending.

- Head 4c98d0c passed all seven workflows, 551 tests and the quality gate (124 files); Codex found no major issues. Add opt-in low-severity SOL005 for loss of named keyword or variadic keyword capacity, with twelve regression tests. This is not full signature binding or behavioral LSP verification. Fresh CI pending.

- Corrected head 1e69d6f passed all seven workflows, 541 tests and the quality gate (124 files); Codex found no major issues. Add opt-in SOL004 to detect reduced positional capacity, including loss of variadic positional acceptance, with ten regression tests. Preserve the existing strategy composition, dependency allowlist and SOL003 meaning. Fresh CI pending.

- Add opt-in low-severity SOL003 for direct local overrides introducing required keyword-only arguments, with numeric-only remediation and twelve regression tests. Static heuristic only; no runtime inspection or target execution. CI pending.
- Initial CI and Codex found two P1 regressions: disallowed core collections imports and outdated strategy-composition expectation. Use typing and a linear dictionary count within the existing allowlist; exercise SOL003 in the composition fixture. No dependency guard or threshold change. Fresh CI pending.

### Phase 3.4B.4b — pinned approval registry loader

- Decode a bounded, strict JSON approval registry only after verifying exact
  bytes against an independently supplied SHA-256 trust anchor. Enforce
  schema version, explicit revocation, duplicate-key rejection, digest
  uniqueness and existing validity/count limits. Test exact content
  matching, expiry and revocation; no signer authentication, freshness
  guarantee, replay protection or execution authorization.

### Phase 3.4B.3 — pinned run approval

- Record PR #48's 466 passing tests across Python 3.11–3.13 and all 18 push/PR CI jobs. Add bounded strict JSON manifest verification against an independent protected SHA-256 pin, exact policy/request binding and actual bundle digest comparison. No implicit approval or execution authorization.
- Add twelve regression tests covering pin mismatch, candidate substitution, policy and case drift, malformed/duplicate fields and authorization flags. Retain previous Docker CI gates. No signer authentication, protected pin distribution, revocation, replay protection or runtime execution. Fresh CI pending.

### Phase 3.4B.2 — private bundle materialization

- Record PR #47's 453 tests across the supported Python matrix and 18 successful CI jobs. Add Linux-only owner-private staging with separate target/suite directories, exclusive file creation, descriptor-relative no-follow verification, exact inventory and metadata checks, bounded reads and recomputed request-bound content digests.
- Add thirteen filesystem regression tests for tampering, missing/extra entries, links, special files, permission drift, unsupported platforms and context cleanup. Retain all prior Docker gates. No runtime mount, provenance authentication, hostile-host immutability guarantee or target execution. New CI pending.

### Phase 3.4B — bundle integrity

- Record PR #46's 441 tests on all three supported Python versions and 18 successful push/PR CI jobs. Add bounded immutable target/suite inventories, strict relative Python paths, unique case IDs and canonical domain-separated SHA-256 hashes. Match both digest identifiers and case inventory count to the request.
- Add twelve regression tests including independently calculated fixed hash vectors. Permit pure hashlib in the inward dependency guard. Keep existing Docker CI gates. No provenance authentication, filesystem materialization, test discovery or execution adapter. Fresh CI pending.

### Phase 3.4A — isolated test contract

- Initial CI: all 441 tests and the multi-engine gate passed on Python 3.12; Python 3.13 rejected both forbidden dataclass replacements with TypeError rather than the expected ValueError (push 48642278814, PR 48642317812). Python 3.11 matrix jobs were cancelled. Accept both exception types in the regression test, verify a permitted replacement succeeds, and verify both authorization flags remain false. No production logic changed. All prior Docker probes and locked build passed; fresh full matrix required before merge.

- Record PR #45's verified cooperative timeout and cleanup evidence. Add an immutable digest-bound request, typed reported outcomes, reserved runner protocol and pure fail-closed report consistency assessor.
- Add thirteen regression tests for request binding, case accounting, exact safety flags, normalized exit codes, skipped tests and incomplete execution. The assessment cannot grant runtime or static quality-gate approval. Retain previous real Docker CI gates; no concrete execution adapter or CLI integration. New CI pending.

### Phase 3.4B.4c — approval replay claim ledger

- Introduce a non-authorizing replay-claim port and owner-private Linux SQLite
  implementation, explicit new-ledger provisioning, strict schema validation,
  serialized single-use exact manifest digest claims and fail-closed unavailable
  results. Claim only after the existing registered approval and bundle match.
  No target execution, distributed anti-rollback guarantee or automatic reset.

### Fixed runtime timeout acceptance

- Record PR #44's successful live OOM and cleanup evidence. Add a separate finite timeout fixture, three-second bounded Docker wait, verified owned running state after timeout, explicit SIGTERM with two-second stop grace and exact graceful exit evidence. Recheck owned inactive state before non-force cleanup.
- Permit shorter bounded private transport deadlines without raising the ten-second cap. Add twelve regression tests and a separate hosted workflow. Live timeout evidence pending; no arbitrary target execution or general cancellation attestation.

### Phase 3.4C.1 — non-consuming isolated preparation observation

- Compose registered approval and verified private staging with read-only
  daemon/image prerequisite evidence. Recheck staged bytes after inspection
  and require known staging-root cleanup before reporting a bound observation.
  Reject incomplete or inconsistent reports, retain no staging path, consume
  no approval and grant no execution, runtime or quality-gate authority.

### Fixed runtime OOM acceptance

- Record PR #43's twelve-control live runtime evidence. Add an independent fixed 128 MiB no-extra-swap OOM fixture with bounded allocation count and deadline, exact stopped configuration, successful Docker wait 137, matching OOMKilled inspection and verified cleanup.
- Add a separate hosted workflow and eleven regression tests. No full runtime claim, arbitrary target execution or timeout cancellation. Live OOM evidence pending.

### Fixed runtime resource behavior

- Record PR #42's successful ten-control real Docker evidence. Add bounded two-worker CPU throttling observation and fixed PID-limit rejection/recovery test, guarded by exact private cgroup prerequisites. Runtime schema v4 requires twelve control groups and bounded diagnostics; five regression tests. Actual CPU/PID behavior remains pending live CI. No OOM or arbitrary target execution.

### Fixed runtime IPv4 network behavior

- Record PR #41's successful nine-control real Docker evidence. Add a loopback-only positive UDP round trip and no-datagram fixed documentation-address route lookup requiring ENETUNREACH. Runtime schema v3 requires a tenth control group and allowlisted diagnostics; five regression tests. Actual IPv4 behavior verification awaits CI; no IPv6 or comprehensive network attestation.

### Fixed runtime filesystem behavior

- Initial real runs passed prior kernel checks and cleanup but failed the new combined behavior verdict. Separate DAC permissions from the read-only test with a checked root-mount /var/tmp fixture and private synthetic workspace child (01733 under owner-private 0700 parent). Preserve EROFS-only acceptance and add per-operation allowlisted diagnostics, plus four regression tests. New live CI pending; exact initial failing subtest was not recorded.

- Record verified eight-group live runtime evidence from PR #40. Add fixed exclusive file creation denial tests for root and workspace (EROFS only) plus a positive /tmp round trip. Require ninth behavior verdict in runtime schema v2; preserve existing kernel checks and fail-closed cleanup.
- Add four regression tests. Live behavior evidence pending; no arbitrary execution or full runtime attestation.

### Phase 3.3B — fixed runtime probe

- Add a CI-only digest-pinned synthetic runtime fixture, requiring the verified stopped configuration before attached start. Validate selected kernel-reported privilege, network, cgroup and mount controls; require clean exit and verified cleanup.
- Add thirteen regression tests and a separate disposable GitHub-hosted integration workflow. Preserve the existing stopped probe and false full-runtime/quality-gate flags. First real runtime CI is pending; no audited-code execution, resource stress or vulnerability assessment.

### Phase 3.3A — stopped isolation evidence

- Follow-up Docker checks and all 374 executed tests passed, with the two index findings absent. The new malformed-list fixture triggered a MYPY-var-annotated finding (run 48629022910, artifact 16446203518); explicitly type the heterogeneous fixture tuple without removing any cases or suppressing Mypy. Full CI revalidation pending.

- Initial push and PR live Docker checks passed reported configuration and cleanup validation; two Mypy index findings blocked the separate quality gate. Use explicit mount-list type narrowing without weakening validation and add a malformed-list regression test. Updated CI verification pending.

- Verify the daemon-reported isolation configuration of the never-started probe, including selected resource, privilege, namespace, mount and fixed-command controls. Reject missing or mismatched required evidence.
- Add a strict configuration_verified flag to the CI evidence schema v2 and nine regression tests. No container execution or runtime isolation claims; actual configuration validation awaits CI.

### Real Docker stopped-probe integration

- Real lifecycle diagnostics identified `create / mount-rejected`. Explicitly set private recursive bind propagation while preserving forced recursive read-only mounting. Distinguish missing source, propagation and recursive-read-only failures. Add three regression tests. The underlying rejection reason and compatibility correction still require real CI verification.

- Subsequent real CI passed daemon and image prerequisites but reported incomplete lifecycle and unverified cleanup. Capture bounded dual-stream Docker diagnostics and emit fixed failure-stage/category evidence, with nine regression tests. No raw daemon output, retry, security-control relaxation or runtime execution. The exact failed command remains undetermined until new CI.

- Address the initial live image-evidence validation failure using the documented Docker API 1.44 image-inspect compatibility shape and exact Docker Hub official repository name equivalence. Preserve explicit empty-volume validation, no API fallback, and fixed diagnostic categories. Six additional regression tests. New live CI pending.

- Add a dedicated GitHub-hosted disposable-worker workflow with a fixed Docker Hub official Python digest fixture, explicitly provisioned outside the harness. Exclude fork PR jobs; never start or execute a container, and never mount target files.
- Validate exact stopped lifecycle and cleanup evidence, preserving false runtime/execution/quality-gate flags. Add six evidence contract tests. Live CI verification pending; no runtime approval or vulnerability attestation.

### Locked release packaging

- Adopt the 31-package build lock from the successful PR #36 artifact after verifying archive, wheel hashes, roots, distribution digests and exact lock bytes.
- Share the hash-checked two-build packaging gate between push/PR CI and release; expose the exact compared final distributions only after metadata checks and offline wheel/sdist install smoke checks.
- Add five build lock profile regression tests. Final package build integration awaits current CI. No release publication, live vulnerability assessment, cross-host guarantee or editable-test backend lock.

### Build integrity candidates

- Diagnose the initial reproducibility failure from PR #36 run 48616562046: wheels matched, source distribution timestamps differed (93 members; payloads and other reviewed metadata matched). Add explicit deterministic sdist packaging, preserving raw archives and comparing the final distribution bytes. Nine additional regression tests; new CI verification pending.

- Add exact build-tool root profile and reuse the strict pip-report lock generator for build candidates.
- Add a CPython 3.12 Linux x86_64 workflow with two fresh hash-checked build environments, independent committed source copies, metadata checks and wheel/sdist SHA-256 comparison. Preserve mismatch evidence and fail the comparison.
- Add nine regression tests for build comparison and build root validation. Build lock adoption, release integration and cross-platform reproducibility remain pending.

### Verified dependency locks

- Adopt three exact verification lock candidates (35 packages each) from the successful PR #34 Linux x86_64 matrix; retain original bytes and record artifact provenance.
- Require validated hash-checked fresh-venv installs in repository CI and release tests. Add six lock validation tests. No unlocked fallback for those targets.
- Build dependencies, composite action, default local installations, non-Linux targets and live advisory checks remain outside this adoption.

### Dependency integrity

- Generate platform-specific verification dependency lock candidates from pip report v1, with strict origin, version, digest, direct pin and platform validation.
- Verify candidate installs in clean Linux x86_64 environments for Python 3.11–3.13 using pip hash checking and dependency/tool smoke tests; upload successful evidence for review.
- Add twelve synthetic-report regression tests. No automatic lock adoption, build reproducibility guarantee or default installation changes.

### Process hardening and quality gate

- Bound combined stdout/stderr from registered Python verification and advisory tools to 8 MiB; fail closed on overflow and timeouts. Isolate tool environments and temporary homes. Add eleven trusted-fixture regression tests.
- Promote complete multi-engine evidence to a blocking high-severity gate in CI and release validation; retain lower-severity findings and the separate architecture gate.
- Direct child cleanup only; no OS process-tree, CPU/RAM or file-write isolation guarantee. Git output remains separately unbounded. Corporate proxy/CA configuration is no longer inherited by advisory tools.

### Self-audit remediation

- Separate the typed stacks of the two Kosaraju traversal passes to address the remaining two Mypy diagnostics.
- Resolve the Git executable in two test fixtures and document the complete 27-finding Bandit review in `docs/self-audit-review.md`; no blanket suppressions. Revalidation pending.

- Address the 31 Mypy diagnostics identified by the initial multi-engine inventory: typed collections, AST node narrowing, nullable probe identities, Git executable validation and heterogeneous SARIF records.
- Preserve malformed-input regression tests with explicitly typed fixtures and narrowly scoped casts for deliberately invalid arguments. No production rule suppression or severity changes. Re-run all engines to verify remediation; findings remain diagnostic until independently reviewed.

### Multi-engine evidence

- Run Ruff, Bandit and Mypy on the whole repository in the existing CI matrix, alongside the unchanged blocking architecture gate.
- Validate complete engine evidence and verdict consistency, upload full SARIF and severity/rule counts, and retain coherent FAIL findings for review before enforcing a finding gate.
- Add ten regression tests. No suppressions or baseline waivers.

### Security

- **Breaking (action input):** restrict `output-file` to a simple basename and use a unique private directory for each report and installation; do not overwrite arbitrary paths.
- Use isolated Python invocation, minimal environments, explicit PyPI index and disabled pip configuration; reject ambiguous engine and option inputs and fail on empty reports.
- Pin the harness CI actions to full commit SHAs, disable checkout credential persistence, and run verification-extra tests and architecture self-audit before release builds.
- Add eight wrapper regression tests and composite-action FAIL/INCOMPLETE integration checks. At that point, transitive hash locks and actual PyPI publication remained outstanding.

### Changed

- Separate import aliases by lexical AST scope instead of flattening every import in a file. Add parameter and local-binding shadowing, nested-scope and comprehension handling, and aliased literal dynamic lookup resolution.
- Add twelve regression tests; document limitations of flow-insensitive resolution.

### Fixed

- Deletion-only Python diffs cannot pass as unchanged with `--allow-no-python-changes`.
- Reconcile the stopped-container probe from PR #18 with the current v0.2.0 architecture, retaining the composite action and release changes. Ten mock lifecycle tests and three Git regression tests; no real Docker runtime acceptance yet.

### Added

- Composite GitHub Action (`action.yml`) to run the audit in other
  repositories' CI with one step, with inputs for path, format, fail-on
  threshold, Git mode, engines and optional SARIF upload to code scanning.
- Release workflow that builds, tests and publishes to PyPI through trusted
  publishing when a GitHub release is published.
- Workflow that self-tests the action on a passing and a failing target.

## [0.2.0] - 2026-12-10

First tagged release. It contains every change since the 0.1.0 development
history below. **Breaking:** Python import paths and the audit adapter
contract changed (see the first entries); the command line is unchanged.

### Licensing and release

- License the project under the MIT License (`LICENSE`).
- Set the package version to 0.2.0.

### Review follow-ups (#19–#23)

- **Breaking (Python import paths):** remove the root-level compatibility
  modules. The `codeaudit` and `codeaudit-sandbox-plan` commands, their
  options, output and exit codes are unchanged; only Python imports are
  affected.

  | Removed | Use instead |
  | --- | --- |
  | `codeaudit.models` | `codeaudit.domain.models` |
  | `codeaudit.rules` (`analyze`) | `codeaudit.domain.ast_rules` (`analyze_ast(source, path, default_strategies(...))`); `RULES` and `finding` from `codeaudit.domain.rule_catalog` |
  | `codeaudit.design` | `codeaudit.domain.design_rules` |
  | `codeaudit.scanner` (`scan`) | `codeaudit.application.source_audit.audit_sources` with `codeaudit.infrastructure.source_provider.FilesystemSourceProvider`; `MAX_BYTES` from `codeaudit.domain.limits` |
  | `codeaudit.git_scan` (`scan_git`) | `codeaudit.application.git_audit.audit_git` with `codeaudit.infrastructure.git_reader.GitReader` |
  | `codeaudit.engines` (`verify`, `parse`, `run_engine`, `ENGINES`) | `codeaudit.application.snapshot_audit.audit_snapshot`, the parsers in `codeaudit.infrastructure.static_tools`, `codeaudit.bootstrap.default_registry()` |
  | `codeaudit.dependencies` | `codeaudit.application.dependency_audit.audit_inventory` and `codeaudit.infrastructure.advisories` |
  | `codeaudit.sarif` | `codeaudit.presentation.sarif` |
  | `codeaudit.module_graph` | `codeaudit.domain.module_graph`, `codeaudit.application.graph_audit`, `codeaudit.infrastructure.graph_policy` |

- **Breaking (adapter contract):** split `AuditRequest`. Adapters now receive
  `DirectoryAuditRequest` or `GitAuditRequest` with only their mode's options;
  `AuditRequest` stays the CLI-facing input of `AuditService`. Custom
  `DirectoryAudit` or `GitAudit` implementations must accept the new types.
- Drop the facade edges from `config/self-architecture.json`. Tests use
  `tests/harness_helpers.py` (`tests.harness_helpers`) instead of the removed modules.

- Close documented rule bypasses (no new rule IDs):
  - SEC001/SEC002/SEC003: resolve literal `getattr(module, "name")`,
    `__import__("module")` and `importlib.import_module("module")` lookups,
    and star imports of the modules the rules know.
  - SEC006: report a query built with interpolation in a local variable and
    then passed to `execute` in the same scope (`SqlVariableRule`).
  - REL001: report broad exceptions inside tuple handlers.
  - SEC005: report credential literals written through string subscripts
    (`os.environ["API_KEY"] = ...`), `os.putenv` and `os.environ.setdefault`.
- Add `builtin_strategy` registration for whole-file built-in rules.
- Add 27 tests for the new detections and their safe variants.
- Docs: add `SECURITY.md` (private vulnerability reporting) and link it from
  the README, CONTRIBUTING and the security model.
- Docs: update `docs/architecture.md` for the SOLID refactor, and replace the
  phase-by-phase Docker notes with one current-state table; align the sandbox
  threat model's status.
- Docs: explain in the README that the capped risk score saturates quickly.
- Add docstrings to the domain, application, presentation and composition
  modules; no code change.
- Refactor for SOLID, with no change to verdicts or rule results:
  - One report order (`domain.models.ordered`) replaces five copies of the
    sort key.
  - `audit_sources` and `audit_git` are split into small helpers and share
    one decode-and-analyze function.
  - Built-in rules register with `@node_rule`; `DEFAULT_STRATEGIES` is derived,
    so adding a rule no longer edits a central tuple.
  - Mode-specific option checks are a table in `application/audit.py`, and
    reserved engine names are one constant.
  - The `codeaudit.engines` facade no longer builds a registry on import, and
    `codeaudit.dependencies` takes its advisory runner from `bootstrap.py`.
- Add ten contract tests for these changes.
- Fix: in snapshot mode (`--engine` or `--graph-policy`), a symbolic link,
  oversized or unreadable file no longer discards the whole snapshot. Readable
  files are still audited, so a blocking finding gives FAIL instead of
  INCOMPLETE; the skipped input is still reported and the module graph is
  marked incomplete.
- Add five regression tests.

### Phase 3.2B

- Add bounded read-only local Docker CLI transport and reported prerequisite checks.
- Add stopped-probe lifecycle contract with fake create/remove tests and explicit cleanup evidence.
- Add seventeen tests; no real container mutation or target execution.


### Phase 3.2A

- Add pure Docker create argv builder with fixed probe and restricted mount syntax.
- Validate supplied image identity, platform and absence of declared volumes.
- Add eleven contract tests; no Docker process or target execution.


### Phase 3.1

- Add immutable sandbox policy with digest-only image references and bounded resource limits.
- Add separate plan-only CLI and deterministic JSON contract; no runtime or target execution.
- Document threat model and runtime acceptance criteria; add eleven contract tests.


### Architecture reconciliation

- Preserve current main architecture and verdict priority while validating malformed engine findings and source records.
- Share the architecture policy between the unit tests and the CLI SARIF self-audit.
- Reject incomplete self-audit evidence and static dependency cycles in CI.
- Add eight regression tests for invalid records and quality-gate evidence.



### Changed — SOLID refactor (no behavior change)

- **Dependency inversion:** infrastructure adapters call the application use
  cases directly instead of the legacy facades. The import cycle between
  `bootstrap`, `engines` and the adapters is gone, and so is the lazy import in
  the composition root. `bootstrap.py` now injects the rule set, the process
  runners, the snapshot factory, the policy loader and the Git reader.
- **Single responsibility:** `module_graph` is split into a pure domain module
  (policy validation and graph analysis over in-memory sources), an application
  merge step and an infrastructure policy loader. Snapshot orchestration moved
  to `application/snapshot_audit.py`. The design checks are three independent
  strategies (layer, size, test quality).
- **Open/closed:** output formats come from a `FORMATTERS` registry, and SARIF
  rendering moved to `presentation/`. Design checks are registered in
  `DESIGN_CHECKS`.
- **Liskov substitution:** any exception from a verification engine now makes
  the run INCOMPLETE instead of crashing it, and the Git adapter reports a
  missing base instead of raising.
- Architecture tests now run the harness's module-graph check on its own
  source (no cycles, no facade dependencies) and forbid lazy imports in the
  composition root. All legacy import paths keep working.

### Documentation

- README rewritten as a concise user guide. Phase notes moved into this
  changelog, and reference material moved into `docs/` (usage, rule catalog,
  architecture, security model, adding a rule), plus `CONTRIBUTING.md`.
- Removed the outdated `test-results.txt` and `self-audit.json` snapshots; CI
  produces current results. Regenerated `examples/sample-report.json`.

### Fixed — review hardening (#12)

- Nested packages named `build`, `dist` or `venv` are now audited. These names
  are skipped only at the audit root, and a nested `venv` only when it contains
  `pyvenv.cfg`.
- SEC002 also detects `os.popen`, `subprocess.getoutput`,
  `subprocess.getstatusoutput`, `asyncio.create_subprocess_shell` and truthy
  `shell` literals.
- SEC003 also detects unsafe `yaml.load` loaders, `yaml.full_load`,
  Unpicklers, `marshal`, `shelve`, `cloudpickle`, `jsonpickle` and
  `pandas.read_pickle`.
- SEC004 also detects `verify=False` on session and client calls,
  `check_hostname = False`, `verify_mode = ssl.CERT_NONE` and
  `session.verify = False`.
- SEC005 also detects keyword arguments, dict keys, camelCase names, tuple
  assignments and `*_TOKEN` names. A bare `test` prefix no longer exempts a
  value.
- mypy uses a harness-owned configuration with explicit package bases, so
  same-named modules no longer abort the run and `src/` layouts resolve.
  Unresolved-import findings are now medium.
- Ruff syntax errors with a null code are reported as `RUFF-E999` instead of
  making the run INCOMPLETE.
- Snapshot failures now report their reason.

### Changed (#12)

- **Exit policy:** a finding at or above the threshold now returns FAIL (1)
  even when other input was incomplete. INCOMPLETE (2) means errors with no
  blocking finding.

### Added (#12)

- `--git-trust-owner` accepts a trusted checkout owned by another user, and Git
  ownership errors now say what to do.
- `--allow-no-python-changes` lets a Git diff with no Python changes pass.

## Development history (0.1.0)

### Phase 2D.5 — source provider boundary (#10)

- `FilesystemSourceProvider` owns directory discovery. `audit_sources`
  consumes typed source and error records, and `scan` accepts an injected
  provider. Snapshots reuse the same selection, size and symlink policies.

### Phase 2D.4 — Git and dependency infrastructure ports (#9)

- Git comparison depends on the `GitSnapshotReader` protocol and reads blob
  sizes before contents. Dependency auditing uses injected inventory and
  advisory callables, and pip-audit runs through the process runner with a
  120-second timeout.

### Phase 2D.3 — extensible AST rule strategies (#8)

- Built-in rules moved to the domain layer as independent `RuleStrategy`
  implementations sharing one parse and alias resolution. Trusted callers can
  add `extra_strategies`. Architecture tests enforce inward imports.

### Phase 2D.2 — application use case and presentation boundary (#7)

- `AuditRequest` validates option combinations, and `AuditService` routes
  directory, Git and dependency audits through injected ports. Report
  formatting moved to `presentation/`.

### Phase 2D.1 — engine contracts and dependency inversion (#6)

- Immutable domain models, `AuditContext`, `AuditEngine` and `ProcessRunner`
  protocols, an `EngineRegistry`, and a composition root in `bootstrap.py`.

### Phase 2C.2 — architecture policy and module graph (#5)

- `--graph-policy` loads an explicit, trusted JSON policy and adds `ARC002`
  (forbidden import), `ARC003` (import cycle) and `MOD001` (unresolvable local
  import).

### Phase 2C — design and test-quality checks (#4)

- `--design-checks` adds `ARC001` (layer violation), `DES001` (complexity),
  `DES002` (function length), `TST001` (constant assertion) and `TST002`
  (placeholder test).

### Phase 2B.2 — type checks and dependency advisories (#3)

- `--engine mypy` with fixed, isolated arguments.
- `--dependency-lock` checks an exact-pin inventory with pip-audit against the
  PyPI advisory service.

### Phase 2B — verification engines (#2)

- `--engine ruff` and `--engine bandit` run on an isolated, Python-only
  snapshot with fixed arguments, a 60-second timeout and strict evidence
  validation.

### Phase 2 — Git diff and SARIF (#1)

- `--git-base` audits Python files changed between committed snapshots.
- SARIF 2.1.0 output.

### Phase 1 — static core

- AST rules `SEC001`–`SEC006`, `REL001`, `REL002`, `PY001`, `QA001`.
- Fail-closed exit policy, risk score, text and JSON output, and CI across
  Python 3.11–3.13.
