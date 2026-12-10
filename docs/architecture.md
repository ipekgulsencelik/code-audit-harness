# Architecture

CodeAudit Harness is organized in layers. Inner layers hold rules and
contracts and do no I/O. Outer layers own the filesystem, Git, subprocesses
and the CLI. Architecture tests in `tests/test_architecture_boundaries.py`
enforce that `domain` and `application` import only inward and from an
allowlist of standard-library modules. They also run the harness's own
module-graph check on its source tree: no import cycles, no layered module
depending on a compatibility facade, and no lazy imports in the composition
root.

```text
cli.py ──► bootstrap.py (composition root)
  │              │
  │              ├─► infrastructure/   filesystem, Git, subprocess, snapshots, tool parsers
  │              └─► application/      use cases and orchestration
  │                        │
  └─► presentation/        └─► domain/  models, ports, rule catalog, AST and design rules
```

## Packages

| Path | Responsibility |
| --- | --- |
| `domain/models.py` | Immutable `Finding` and `Report`, severity weights, risk score and exit-code policy |
| `domain/ports.py` | Structural contracts: `SourceProvider`, `AuditEngine`, `ProcessRunner`, `GitSnapshotReader`, `InventoryReader`, `AdvisoryLookup` |
| `domain/rule_catalog.py` | Rule IDs, severities, messages and remediation for built-in rules |
| `domain/ast_rules.py` | `RuleStrategy` protocol, built-in AST rule strategies and the shared `analyze_ast` analyzer |
| `domain/design_rules.py` | Opt-in design checks (`DESIGN_CHECKS`): layer, size and test-quality heuristics, each independent |
| `domain/module_graph.py` | Graph policy model and validation, module indexing, import resolution and cycle detection over in-memory sources |
| `domain/limits.py` | Shared size limits |
| `application/audit.py` | `AuditRequest` validation and `AuditService`, which routes to directory, Git and dependency audits |
| `application/source_audit.py` | Analyzes typed source records from any `SourceProvider` |
| `application/git_audit.py` | Compares two committed trees through a `GitSnapshotReader` |
| `application/snapshot_audit.py` | Snapshot audit: built-in rules, selected engines and the module graph over one snapshot |
| `application/graph_audit.py` | Merges module-graph evidence into a report |
| `application/verification.py` | `EngineRegistry` and engine orchestration with evidence validation |
| `application/dependency_audit.py` | Merges advisory evidence into a report |
| `infrastructure/source_provider.py` | `FilesystemSourceProvider`: bounded, symlink-safe directory reading |
| `infrastructure/snapshot.py` | `temporary_snapshot`: Python-only temporary copy used by engines and the module graph |
| `infrastructure/graph_policy.py` | Reads a trusted policy file |
| `infrastructure/git_reader.py` | `GitReader`: hardened `git` subprocess adapter |
| `infrastructure/process.py` | `LocalProcessRunner`: `python -I -m <tool>` with timeout and filtered environment |
| `infrastructure/static_tools.py` | Ruff, Bandit and mypy strategies and their output parsers |
| `infrastructure/advisories.py` | Pinned-inventory reader and pip-audit adapter |
| `infrastructure/audit_adapters.py` | Adapters that connect `AuditService` to the application use cases; all collaborators are injected |
| `presentation/formatters.py` | `FORMATTERS` registry: text, JSON and SARIF rendering |
| `presentation/sarif.py` | SARIF 2.1.0 serialization |
| `bootstrap.py` | Composition root: chooses the rule set, engines, process runners and adapters |
| `cli.py` | Argument parsing; turns options into an `AuditRequest` and renders the report |

`scanner.py`, `rules.py`, `design.py`, `engines.py`, `git_scan.py`,
`dependencies.py`, `models.py`, `sarif.py` and `module_graph.py` are
compatibility facades that keep the original public import paths working.
Nothing inside the layered packages or the composition root imports them. New
code should import from the layered packages.

## Audit flow

1. `cli.main` parses options and builds an `AuditRequest`.
2. `AuditService.execute` validates the request and picks an audit:
   - **Directory, built-in rules only:** `FilesystemSourceProvider` →
     `audit_sources` → `analyze_ast`.
   - **Directory with engines or a graph policy:** `audit_snapshot` asks the
     injected `SnapshotFactory` for a snapshot, reads it once, runs the
     built-in rules and each selected engine on it, then merges the
     module-graph findings.
   - **Git:** `GitReader` lists both trees, and each changed Python blob goes
     through `analyze_ast`.
3. If `--dependency-lock` is set, advisory findings are merged in.
4. The `Report` decides the exit code, and a formatter renders it.

Every step fails closed. An adapter turns its failures into report errors and
an `incomplete` engine status instead of raising.

## Extension points

- **AST rules:** implement `RuleStrategy.evaluate(context)` and pass it to
  `analyze(source, path, extra_strategies=(...))`, add it to
  `DEFAULT_STRATEGIES`, or inject a different rule set (`RuleSet`) into the
  adapters in `bootstrap.py`. See [adding a rule](adding-a-rule.md).
- **Design checks:** add a function yielding `(rule key, line)` to
  `DESIGN_CHECKS` in `domain/design_rules.py`.
- **Output formats:** add a renderer to `FORMATTERS` in
  `presentation/formatters.py`. The CLI offers every registered format.
- **Verification engines:** implement `AuditEngine` (`name` and
  `analyze(context)`) and register it in an `EngineRegistry`. Pass the registry
  to `verify(..., registry=...)` or wire it in `bootstrap.py`. Any exception an
  engine raises makes the run INCOMPLETE; it never crashes the audit.
- **Sources and Git:** inject a `SourceProvider` into `scan(..., provider=...)`
  or a `reader_factory` into `scan_git(...)`. Tests use in-memory fakes this
  way.

Extensions are code supplied by a trusted caller. Audited projects can never
register plugins, rules or configuration.

## Known structural debt

- `AuditRequest` carries the options of every mode, and adding a new audit
  mode still means extending `AuditRequest.validate` and `AuditService`.
- The finding sort order is repeated in a few application modules.

## Repository architecture gate

The explicit policy in `config/self-architecture.json` is shared by the
architecture unit test and the CLI self-audit. CI rejects high-severity
findings, incomplete evidence, forbidden dependency edges and static import
cycles, even though cycles are normally medium severity.

```sh
codeaudit . --require-tests --design-checks --graph-policy config/self-architecture.json --fail-on high --format sarif > audit.sarif
python scripts/check_self_audit.py audit.sarif
```

This is a repository regression gate, not a general SARIF schema validator
or a formal SOLID proof. The policy, workflow and tests must be protected
through independent repository review. External engines are not yet required
for the full repository self-audit. The documented FAIL-before-INCOMPLETE
exit-code priority remains unchanged.

## Dynamic verification (Phase 3.1, planning only)

`domain/sandbox.py` defines validated immutable resource policy;
`application/sandbox_plan.py` produces a deterministic declarative plan;
`sandbox_cli.py` is a separate presentation entry point. No execution adapter
exists yet. This separation keeps static audit verdicts independent of future
runtime evidence. See [sandbox threat model](sandbox-threat-model.md).

Phase 3.2A adds `infrastructure/docker_plan.py`, a pure Docker argv builder
and image metadata validator. There is still no executable Docker transport.
The existing static audit and sandbox-plan CLI are unchanged.

Phase 3.2B adds `docker_transport.py` (read-only bounded inspection),
`docker_preflight.py` (reported prerequisites) and `docker_lifecycle.py`
(stopped-probe contract with fake-only mutation). No dynamic execution is
wired to the composition root.

Phase 3.2C adds `infrastructure/docker_stopped_probe.py`, an explicit library-only stopped-container adapter using the bounded private transport. It has no target-code input and no start operation. The read-only inspector retains its separate command allowlist. Static CLI and plan CLI are unchanged.
