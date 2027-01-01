# Usage

```text
codeaudit [PATH] [options]
python -m codeaudit [PATH] [options]
```

`PATH` is the directory to audit (default: the current directory). In Git
mode it must be the repository root.

## Options

| Option | Mode | Description |
| --- | --- | --- |
| `--fail-on {low,medium,high,critical}` | all | Lowest severity that fails the run. Default: `high`. |
| `--format {text,json,sarif}` | all | Output format. Default: `text`. |
| `--require-tests` | directory | Add `QA001` (high) when no file named `test_*.py` or `*_test.py` was scanned. Tests are not executed. |
| `--design-checks` | all | Enable the design and test-quality heuristics (`ARC001`, `DES*`, `DEBT001`, `SOL001`–`SOL010`, `INT001`–`INT003`, `TST*`). |
| `--git-base REF` | Git | Audit only Python files added or modified between `REF` and committed `HEAD`. |
| `--git-trust-owner` | Git | Accept a trusted checkout owned by another user (typical in container CI). |
| `--allow-no-python-changes` | Git | PASS when the diff verifiably changes no Python file. Default: INCOMPLETE. |
| `--engine {ruff,bandit,mypy}` | directory | Run an installed verification engine. Repeat the option to run several. |
| `--dependency-lock FILE` | directory | Check a pinned inventory (relative to `PATH`) against the PyPI advisory database. **Sends package names and versions online.** |
| `--graph-policy FILE` | directory | Check imports against a trusted JSON architecture policy. |
| `--graph-policy-sha256 HEX` | directory | Verify the exact policy bytes against a trusted lowercase SHA-256 pin. Requires `--graph-policy`. |

Invalid combinations, such as `--engine` together with `--git-base`, are
rejected with exit code 2 before any analysis starts.

## Directory mode

```sh
codeaudit /path/to/project --require-tests
```

Every `.py` file under `PATH` is read (up to 1 MB per file) and analyzed.

- **Skipped everywhere:** `.git`, `.venv`, `node_modules`, `__pycache__`,
  `.tox`, `.nox`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`.
- **Skipped only at the audit root:** `build`, `dist`, `venv`. A nested `venv`
  is also skipped when it contains `pyvenv.cfg`. Nested packages with these
  names, such as `app/build/`, are audited.
- Symbolic links are never followed. A symlinked Python file or directory, an
  oversized file, an undecodable file or a traversal error makes the run
  INCOMPLETE. Other files are still analyzed and reported.
- A directory with no Python files is INCOMPLETE.

## Git mode

```sh
codeaudit . --git-base origin/main --format sarif > audit.sarif
```

Git mode compares the exact base commit with committed `HEAD`, not the
merge-base. It reads added and modified Python blobs straight from the object
database:

- Uncommitted changes are ignored. Deleted files are not analyzed.
- Files in normally excluded directories are included if they changed.
- The report records `scope: git-diff`, `base_commit` and `head_commit`. The
  risk score covers only the changed files.
- With no added or modified Python blob the run is INCOMPLETE, unless you
  pass `--allow-no-python-changes` and the Python trees are identical.
  Deletion-only Python diffs and read failures remain INCOMPLETE even with
  that option. If added/modified Python blobs exist, the audit covers those
  blobs only; a deleted module's impact is not analyzed.
- `--require-tests`, `--engine`, `--dependency-lock` and `--graph-policy`
  need directory mode. Run a separate directory audit for them.

Requirements and trust:

- A local `git` executable and both commits available locally (use enough
  fetch depth in CI).
- In CI, pass an independently trusted base SHA, not a ref that the change
  under review can move.
- Global and system Git configuration and `GIT_*` environment variables are
  ignored, and `core.fsmonitor` is disabled. Repository-local metadata must be
  trusted: do not run Git mode on an untrusted `.git` directory or with an
  attacker-controlled `PATH`.
- Because global configuration is ignored, a CI-level `safe.directory` entry is
  not seen. If Git reports "dubious ownership", add `--git-trust-owner`. It
  trusts only the audited root, so use it only for a checkout you already
  trust.

## Verification engines

```sh
python -m pip install ".[verification]"
codeaudit /path/to/project --engine ruff --engine bandit --engine mypy
```

The harness copies only the Python files (at most 32 MB and 4,000 files) into
a temporary snapshot. Both the built-in rules and the engines analyze that
snapshot. Target configuration files are never copied, and each tool runs
with isolated Python (`-I -X utf8`), fixed arguments, a clean environment,
a fresh temporary home, a 60-second timeout and an 8 MiB combined
stdout/stderr limit. Oversized output is incomplete, not truncated. The
advisory tool uses a 120-second timeout and the same output cap. Custom
proxy/CA and package-index environment settings are not inherited.

Files that cannot be copied (symbolic links, files over 1 MB, unreadable
files) are left out of the snapshot and reported as errors. Findings from
the files that were copied still count, so a blocking finding fails the run;
otherwise the run is INCOMPLETE and the module graph is not evaluated.

| Engine | Configuration | Severity mapping |
| --- | --- | --- |
| Ruff | `--isolated`, rules `E4,E7,E9,F`, `noqa` ignored | `F821`–`F823`, `E9xx` and syntax errors (`E999`) high; others medium |
| Bandit | `--ignore-nosec` | Bandit's own severity |
| mypy | Harness-owned config written outside the snapshot, explicit package bases (snapshot root and `src/`), `--no-site-packages`, `--check-untyped-defs` | `import-not-found` and `import-untyped` medium; other errors high |

A missing tool, an unexpected exit code, an exit code that does not match the
diagnostics, or a finding outside the snapshot makes the run INCOMPLETE. Tool
messages and source lines are not copied into reports. Look up the rule ID in
the tool's own documentation.

Third-party packages are not installed, so mypy cannot see their types.
Inline `# type: ignore` and `Any` can hide errors.

## Dependency advisories

```sh
codeaudit /path/to/project --dependency-lock requirements-audit.txt
```

The inventory must be a flat UTF-8 file of exact numeric pins
(`requests==2.32.5`), with optional blank lines and full-line comments. URLs,
includes, markers, options, extras, ranges and duplicates are rejected. The
file may contain at most 500 packages and 128 KB.

pip-audit queries the PyPI advisory service with `--no-deps --strict`. Every
known advisory becomes a high `DEP-<id>` finding. The harness does not resolve
dependencies: supply a complete transitive inventory yourself. A malformed
inventory, a failed lookup, or a package missing from the evidence makes the
run INCOMPLETE.

## Architecture policy

```sh
codeaudit /path/to/project --graph-policy /trusted/architecture-policy.json
```

```json
{
  "package": "app",
  "source_root": "src",
  "forbidden": [
    {"from": "app.domain", "to": "app.infrastructure"},
    {"from": "app.domain", "to": "fastapi"}
  ]
}
```

The policy names one top-level package, its relative source root, and up to
100 forbidden `from → to` module-prefix pairs. Keep it outside the audited
checkout, or load it from a protected ref: it is never discovered in target
code. See [rules](rules.md#module-graph-rules---graph-policy) for `ARC002`, `ARC003` and
`MOD001`, and [`examples/architecture-policy.json`](../examples/architecture-policy.json).

For CI, optionally pin the exact policy bytes using a digest obtained from an
independently trusted source, such as a protected repository revision or
protected CI configuration:

```sh
codeaudit /path/to/project --graph-policy /trusted/architecture-policy.json \
  --graph-policy-sha256 "$TRUSTED_POLICY_SHA256"
```

The pin must contain exactly 64 lowercase hexadecimal characters. Do not
derive the expected hash from an untrusted checkout during the audit; doing
so defeats the integrity check. Even whitespace changes alter the digest.
The harness reads the bytes once, verifies the optional pin and parses those
same bytes. A mismatched or unverified requested pin makes the run INCOMPLETE before
scanning and skips any optional dependency advisory lookup. Duplicate
JSON fields are rejected even without a pin. This checks byte integrity, not
publisher identity, and a matched pin does not imply the audited code passes.
The composite action treats its empty optional pin input as unpinned. If
your CI requires a pin, ensure the protected value is present before invoking
the action; never silently substitute an empty value.

For a successfully loaded policy, JSON reports include
`graph_policy_sha256` and `graph_policy_pin_verified`; SARIF uses
`graphPolicySha256` and `graphPolicyPinVerified`. Text and HTML show the
digest and whether a pin matched. Unpinned runs report the digest with a
false verification flag. Invalid policies do not include successful-load
evidence. History partitions policy versions by the loaded byte digest and
pin status; earlier policy history without a digest is not mixed with it.


## Output formats

- **text**: one line per finding with its remediation, then a summary line.
  Paths and errors are ASCII-escaped, so they cannot inject terminal control
  sequences.
- **json**: `schema_version`, `status`, `risk_score`, `files_scanned`,
  `fail_on`, `findings`, `errors`, `scope`, `base_commit`, `head_commit` and
  `engine_status`. See [`examples/sample-report.json`](../examples/sample-report.json).
- **sarif**: SARIF 2.1.0 with rule metadata, locations, invocation status and
  scan errors as tool notifications. Upload is not configured.

Reports contain relative paths, line numbers, rule IDs, severities and
remediation text. Paths can themselves be sensitive, so review reports before
you publish them.

## Running in CI

The repository's own workflow (`.github/workflows/ci.yml`) is a self-test, not
a hardened gate for untrusted pull requests. To gate external or AI-generated
changes:

1. Install a trusted, pinned release of the harness in a separate job.
2. Check out the target separately. Use read-only permissions and no secrets.
3. Protect the workflow and any policy file from modification by the pull
   request under review.
4. Never install the target's packages or run its tests in a privileged job.
5. Enforce the CLI exit code. Upload SARIF as evidence if you need it.

```yaml
- run: python -m pip install "codeaudit-harness[verification] @ git+https://github.com/ipekgulsencelik/code-audit-harness@<trusted-sha>"
- run: codeaudit target --git-base "${{ github.event.pull_request.base.sha }}" --format sarif > audit.sarif
```

## GitHub Action

The repository root contains a composite action (`action.yml`). It sets up
Python, installs the harness from the action's own ref into a virtual
environment under `RUNNER_TEMP`, runs `codeaudit`, optionally uploads SARIF,
and then enforces the exit code. The audited project is never installed.

Pin the action to an independently reviewed full commit SHA, not a mutable tag or branch.

### Inputs

| Input | Default | Maps to |
| --- | --- | --- |
| `path` | `.` | `PATH` |
| `format` | `text` | `--format` (`text`, `json`, `sarif`) |
| `fail-on` | `high` | `--fail-on` |
| `upload-sarif` | `false` | Upload to code scanning; needs `format: sarif` and `security-events: write` |
| `sarif-category` | `codeaudit` | Code scanning category |
| `output-file` | `codeaudit-report.<ext>` | Optional simple basename (1–128 ASCII letters, digits, dots, underscores or hyphens; starts with a letter or digit), never a path |
| `git-base` | | `--git-base` |
| `git-trust-owner` | `false` | `--git-trust-owner` |
| `allow-no-python-changes` | `false` | `--allow-no-python-changes` |
| `require-tests` | `false` | `--require-tests` |
| `design-checks` | `false` | `--design-checks` |
| `graph-policy` | | `--graph-policy` |
| `graph-policy-sha256` | | `--graph-policy-sha256` |
| `engines` | | One `--engine` per entry, space- or comma-separated |
| `dependency-lock` | | `--dependency-lock` |
| `python-version` | `3.12` | Python used to run the harness |

The pinned engine versions from the `verification` extra are installed only
when `engines` or `dependency-lock` is set. Installation uses a unique private
runner-temp directory, a clean environment, the explicit PyPI index and
wheel-only third-party dependencies. The trusted local harness is built from
its own source. System/user pip configuration is disabled. This is not a
hash-locked transitive dependency installation.

**Breaking (action input):** `output-file` is a basename, not an absolute or
relative path. Each invocation writes into a new private directory under
`RUNNER_TEMP`. Use the `report-file` output to locate it; do not assume a fixed
path. The action runs the installed harness in Python isolated mode with a
minimal environment. Custom package indexes and inherited proxies are not
supported by this default installation path. The trusted Linux runner,
action ref, workflow inputs, Git metadata and policy remain trust assumptions.

### Outputs

| Output | Value |
| --- | --- |
| `status` | `PASS`, `FAIL` or `INCOMPLETE` |
| `exit-code` | The CLI exit code |
| `report-file` | Path of the report, for example to upload as an artifact; empty if no report was produced |

The final step fails unless the exit code is 0. To keep the job going and act
on the outputs yourself, set `continue-on-error: true` on the step.

### Pull request example (Git mode)

The example pins the reviewed v0.3.0 pre-release source revision from PR
#156. Use an independently verified release commit when upgrading;
do not assume a pending version tag already exists.

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: ipekgulsencelik/code-audit-harness@4be725d410eb67165a7adbbde3577b711b2d4f5f
        with:
          git-base: ${{ github.event.pull_request.base.sha }}
          allow-no-python-changes: true
```

For SARIF upload on pull requests from forks, the token is read-only, so
`upload-sarif` fails there; upload the `report-file` as an artifact instead.
The hardening notes in [Running in CI](#running-in-ci) apply to the action
too.


### SOLID findings in HTML reports

Use `codeaudit . --design-checks --html-report audit.html` (choose a new
file in a trusted directory). The HTML summary groups observed SOL001–SOL010
findings by principle and severity, including zero counts. Zero does not
establish that a check ran or passed. Incomplete reports show partial evidence;
ARC rules are excluded from the SOLID table. History dashboard filters do not
alter this full-report summary. JSON, SARIF, exit codes and risk scores retain
the existing semantics.

### Refactoring review priorities

The offline HTML report also lists up to ten files with observed architecture,
design, technical-debt or SOLID findings (ARC001–ARC003, DES001–DES003,
DEBT001, SOL001–SOL010). The ordering uses descending critical, high, medium
and low occurrence counts, then ascending file path. Each row includes counts
and distinct rule IDs. Other findings stay in the full report. The table
is not a remediation-hours estimate, compliance score or security priority
ranking. Zero matching observations do not prove that checks ran or passed;
partial evidence is marked. JSON, SARIF, history filters and verdicts are unchanged.

### Technical debt review signals

The HTML report groups the same exact design rule IDs as the refactoring
queue into four categories and counts current occurrences. With local history,
new, unchanged and no-longer-observed occurrences are shown only for comparable
complete directory runs. Otherwise those columns show N/A. Comparison uses
rule, severity, file and line; moving a finding or changing its severity can
produce both a new and a no-longer-observed occurrence. Disappearance is not
proof of remediation. Current partial counts are marked. No estimate of work
hours, cost or code coverage is inferred. The existing JSON/SARIF and gate
contracts remain unchanged.

### Deterministic code intelligence

`--design-checks` also enables INT001, a bounded same-suite reachability
review. It reports the first unreachable statement following an unconditional
return, raise, break or continue. It does not infer arbitrary control flow
or call a model. Findings use the existing report and gate contracts.

INT002 additionally reviews consecutive literal overwrites of one simple
local name directly in a function or a loop body within that function.
It is a low-severity signal, not full liveness
analysis or an automatic removal recommendation.

INT003 reviews direct mutable literal and comprehension defaults in
functions and lambdas. Repeated calls may share the same mutable object;
review whether that is intentional. No automatic edits or general type
inference are performed.

INT004 is a cross-file review signal enabled only when `--design-checks`
and `--graph-policy` are both selected. It reports modules with at least
eight distinct explicit outgoing local graph edges, excluding package
initializer and conventionally named test source files. Existing graph
rules and default gate thresholds are unchanged.
