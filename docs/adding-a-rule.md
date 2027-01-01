# Adding a rule

Built-in rules live in the domain layer and do no I/O. A rule receives an
already-parsed AST and returns findings. The analyzer parses each file once,
resolves import aliases once and runs every strategy over the same context.

## 1. Register the rule metadata

Add an entry to `RULES` in `src/codeaudit/domain/rule_catalog.py`. The key is
internal; the code is the public, stable rule ID.

```python
"weak_hash": Rule("SEC007", Severity.MEDIUM,
                  "Weak hash algorithm used for a security purpose.",
                  "Use hashlib.sha256 or a dedicated password hashing function."),
```

Guidelines:

- **ID:** use the next free number in the family (`SEC`, `REL`, `PY`, `QA`,
  `ARC`, `DES`, `DEBT`, `SOL`, `INT`, `TST`). Never reuse or renumber an ID that has been released.
- **Severity:** `high` for likely security or correctness defects, `medium`
  for review signals. Remember that `high` fails the default gate.
- **Message:** describe the pattern, not the specific code. Never include
  source text or literal values.
- **Remediation:** one actionable sentence.

## 2. Write the predicate

For a node-level check, add a predicate to `src/codeaudit/domain/ast_rules.py`
and register it with the `@node_rule` decorator, using the catalog key from
step 1. `DEFAULT_STRATEGIES` is built from these registrations, so no central
list needs editing. The decorator rejects a key without a catalog entry and a
key that is already registered.

```python
WEAK_HASHES = frozenset({"hashlib.md5", "hashlib.sha1"})


@node_rule("weak_hash")
def weak_hash(node, context):
    return (isinstance(node, ast.Call)
            and resolve(node.func, context.aliases_for(node.func)) in WEAK_HASHES)
```

Define the predicate before `DEFAULT_STRATEGIES` in that module; registrations
made after it is built are not part of the default rule set.

For a custom strategy, `context.aliases` is the module-scope view. Use
`context.aliases_for(node)` for a particular expression.

Available helpers:

| Helper | Use |
| --- | --- |
| `resolve(node, context.aliases_for(node))` | Dotted name resolved in the node's lexical scope (`sp.run` → `subprocess.run`) |
| `dotted(node)` | Dotted name without alias resolution |
| `literal_truthy(call, key)` / `literal_falsy(call, key)` | Keyword set to a truthy, or a falsy non-`None`, literal |
| `context.is_test_file` | Whether the file is named `test_*.py` or `*_test.py` |

For a check that needs more than one node at a time, implement the
`RuleStrategy` protocol directly: a class with
`evaluate(self, context) -> tuple[Finding, ...]`. Build findings with
`finding(key, context.path, line)`. Make it a built-in rule with
`builtin_strategy(MyRule())` before `DEFAULT_STRATEGIES` is built;
`SqlVariableRule` is an example.

Keep the domain layer pure: allowed imports are the domain package and the
standard-library modules allowlisted in
`tests/test_architecture_boundaries.py`. Opt-in design rules belong in
`domain/design_rules.py`: write a function that takes `(tree, path,
is_test_file)` and yields `(rule key, line)`, and add it to `DESIGN_CHECKS`.
It then runs behind `--design-checks`.

## 3. Test it

Add tests that cover:

- a positive case, including an aliased import (`import hashlib as h`);
- the safe variant that must not be reported;
- any placeholder or test-file exception;
- for secrets, that the literal value does not appear in `repr(findings)`.

```python
def test_weak_hash(self):
    self.assertEqual(rules("import hashlib as h\nh.md5(data)"), ["SEC007"])
    self.assertEqual(rules("import hashlib\nhashlib.sha256(data)"), [])
```

Put snippets of risky code **inside strings**, as the existing tests do. The CI
self-audit scans this repository, so real risky code in a test file would fail
it.

## 4. Document it

- Add the rule to [docs/rules.md](rules.md) with its blind spots.
- Add a short line to the README rule table if the rule is always on.
- Add an entry under `Unreleased` in [CHANGELOG.md](../CHANGELOG.md).

## Adding a verification engine

1. Implement the `AuditEngine` protocol (`name` and
   `analyze(context) -> tuple[Finding, ...]`), or reuse `StaticTool` in
   `infrastructure/static_tools.py` with fixed arguments and a parser.
2. Run the tool only through a `ProcessRunner`, never with a shell. Never read
   target configuration, and pass every option explicitly.
3. Make the parser strict: raise `EngineError` on unexpected output, unknown
   exit codes, findings outside `context.files`, or an exit code that does not
   match the diagnostics.
4. Register it in `default_registry()` in `composition/engines.py`. Pin the tool version
   in the `verification` extra in `pyproject.toml`.
5. Test it with a fake runner (see `tests/test_engine_contracts.py`) and, when
   the tool is installed, with one real integration test.
