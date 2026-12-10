# Architecture

CodeAudit Harness is organized in layers. Inner layers hold rules and
contracts and do no I/O. Outer layers own the filesystem, Git, subprocesses
and the CLI. Architecture tests in `tests/test_architecture_boundaries.py`
enforce that `domain` and `application` import only inward and from an
allowlist of standard-library modules.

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
| `domain/design_rules.py` | Opt-in complexity, length, layer and test-quality heuristics |
| `domain/limits.py` | Shared size limits |
| `application/audit.py` | `AuditRequest` validation and `AuditService`, which routes to directory, Git and dependency audits |
| `application/source_audit.py` | Analyzes typed source records from any `SourceProvider` |
| `application/git_audit.py` | Compares two committed trees through a `GitSnapshotReader` |
| `application/verification.py` | `EngineRegistry` and engine orchestration with evidence validation |
| `application/dependency_audit.py` | Merges advisory evidence into a report |
| `infrastructure/source_provider.py` | `FilesystemSourceProvider`: bounded, symlink-safe directory reading |
| `infrastructure/snapshot.py` | Python-only temporary copy used by engines and the module graph |
| `infrastructure/git_reader.py` | `GitReader`: hardened `git` subprocess adapter |
| `infrastructure/process.py` | `LocalProcessRunner`: `python -I -m <tool>` with timeout and filtered environment |
| `infrastructure/static_tools.py` | Ruff, Bandit and mypy strategies and their output parsers |
| `infrastructure/advisories.py` | Pinned-inventory reader and pip-audit adapter |
| `infrastructure/audit_adapters.py` | Adapters that connect `AuditService` to the concrete audits |
| `presentation/formatters.py` | Text and JSON rendering |
| `sarif.py` | SARIF 2.1.0 serialization |
| `module_graph.py` | Policy loading and local import-graph analysis |
| `bootstrap.py` | Composition root: wires the default engines and adapters |
| `cli.py` | Argument parsing; turns options into an `AuditRequest` and renders the report |

`scanner.py`, `rules.py`, `design.py`, `engines.py`, `git_scan.py`,
`dependencies.py` and `models.py` are compatibility facades that keep the
original public import paths working. New code should import from the layered
packages.

## Audit flow

1. `cli.main` parses options and builds an `AuditRequest`.
2. `AuditService.execute` validates the request and picks an audit:
   - **Directory, built-in rules only:** `FilesystemSourceProvider` →
     `audit_sources` → `analyze_ast`.
   - **Directory with engines or a graph policy:** create a snapshot, run the
     built-in rules on it, run each selected engine through the registry, then
     merge the module-graph findings.
   - **Git:** `GitReader` lists both trees, and each changed Python blob goes
     through `analyze_ast`.
3. If `--dependency-lock` is set, advisory findings are merged in.
4. The `Report` decides the exit code, and a formatter renders it.

Every step fails closed. An adapter turns its failures into report errors and
an `incomplete` engine status instead of raising.

## Extension points

- **AST rules:** implement `RuleStrategy.evaluate(context)` and pass it to
  `analyze(source, path, extra_strategies=(...))`, or add it to
  `DEFAULT_STRATEGIES`. See [adding a rule](adding-a-rule.md).
- **Verification engines:** implement `AuditEngine` (`name` and
  `analyze(context)`) and register it in an `EngineRegistry`. Pass the registry
  to `verify(..., registry=...)` or wire it in `bootstrap.py`.
- **Sources and Git:** inject a `SourceProvider` into `scan(..., provider=...)`
  or a `reader_factory` into `scan_git(...)`. Tests use in-memory fakes this
  way.

Extensions are code supplied by a trusted caller. Audited projects can never
register plugins, rules or configuration.

## Known structural debt

- The infrastructure adapters still call through the compatibility facades,
  and `bootstrap.py` uses a lazy import to avoid an import cycle.
- `module_graph.py` and `sarif.py` sit outside the layered packages, and the
  module graph reads files itself instead of going through a port.
- Strategy setup and finding sort order are repeated across several modules.
