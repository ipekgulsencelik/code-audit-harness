# CodeAudit Harness

[![Harness self-test](https://github.com/ipekgulsencelik/code-audit-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/ipekgulsencelik/code-audit-harness/actions/workflows/ci.yml)
![Python 3.11–3.13](https://img.shields.io/badge/python-3.11%E2%80%933.13-blue)
![Runtime dependencies: none](https://img.shields.io/badge/runtime%20deps-stdlib%20only-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

A deterministic, fail-closed static audit gate for Python code, built for
reviewing AI-generated changes.

CodeAudit Harness **never imports or executes the code it audits**. It parses
source into an AST, applies security, reliability and design rules, can
optionally add independent evidence from Ruff, Bandit, mypy and pip-audit, and
returns a single verdict that CI can enforce: **PASS**, **FAIL** or
**INCOMPLETE**.

```text
HIGH     SEC002 'sample.py':7 Subprocess uses a shell or os.system.
         Fix: Pass a fixed argument vector with shell=False; validate inputs.
HIGH     SEC004 'sample.py':8 TLS certificate verification explicitly disabled.
         Fix: Enable certificate verification and configure trusted CAs.
FAIL | files=1 | risk=100/100 | findings=4
```

## Features

- **No target execution.** Source is parsed and compiled for syntax checks
  only. Target configuration, plugins and dependencies are never loaded.
- **Fail-closed verdicts.** Unreadable files, failed tools and malformed
  evidence make a run INCOMPLETE. They never count as a pass.
- **Two scopes.** Audit a whole directory, or only the Python files that
  changed between two committed Git snapshots.
- **Built-in rules** for dynamic execution, shell injection, unsafe
  deserialization, disabled TLS verification, hard-coded credentials, SQL
  built by string interpolation, swallowed exceptions and more.
- **Optional verification engines:** Ruff, Bandit and mypy run on an isolated
  Python-only snapshot with fixed arguments; pip-audit checks an explicit
  pinned inventory.
- **Architecture checks:** opt-in layer and test-quality heuristics, plus a
  trusted, explicit module-graph policy with optional SHA-256 pinning.
- **CI-ready output:** text, JSON and SARIF 2.1.0.

## Installation

v0.3.0 (alpha) was published on 2027-01-02 on
[GitHub](https://github.com/ipekgulsencelik/code-audit-harness/releases/tag/v0.3.0)
and [PyPI](https://pypi.org/project/codeaudit-harness/0.3.0/).
See the [release verification record](docs/release-readiness.md) for the
verified release commit, distribution hashes and limitations.

Requires Python 3.11 or newer. The core has no runtime dependencies beyond the
standard library.

```sh
git clone https://github.com/ipekgulsencelik/code-audit-harness
cd code-audit-harness
python -m pip install .                    # core
python -m pip install ".[verification]"    # optional: Ruff, Bandit, mypy, pip-audit
```

Install the harness from a trusted source into its own environment. **Do not
install the project you are auditing.**

Install the verified published release from PyPI:

```sh
python -m pip install codeaudit-harness==0.3.0
```

For hash-verified installation, use the distribution digests recorded in
[release verification](docs/release-readiness.md#verified-publication).

## GitHub Action

Run the audit in another repository's CI with one step. The action installs
the harness from its own pinned ref into an isolated virtual environment; it
never installs or imports the code under audit. The action ships from the
v0.3.0 release. The examples below pin the full commit SHA verified to match
the published v0.3.0 tag. For subsequent releases, pin the independently
verified release commit.

```yaml
- uses: actions/checkout@v7
- uses: ipekgulsencelik/code-audit-harness@23cf7d30c6e48591037e5b2ac6a46a835941e6fc
```

With SARIF uploaded to GitHub code scanning:

```yaml
jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # needed only for upload-sarif
    steps:
      - uses: actions/checkout@v7
      - uses: ipekgulsencelik/code-audit-harness@23cf7d30c6e48591037e5b2ac6a46a835941e6fc
        with:
          path: .
          format: sarif
          upload-sarif: true
          fail-on: medium
```

The step fails when the verdict is FAIL or INCOMPLETE, after the SARIF upload,
so findings still reach code scanning. All inputs, outputs and a pull-request
(Git mode) example are in [docs/usage.md](docs/usage.md#github-action).

## Automatic PR review

On PR open, update, reopen or ready-for-review, **CodeAudit PR review**
annotates added Python lines in GitHub Checks. Look in the check summary
for counts and in Files changed for annotations on matching lines. The bot
uses read-only repository access and creates no persistent review comments.
A newer run cancels a superseded run for the same PR.

The reviewer uses the base revision's code (with a pinned initial script
for the introducing PR) and reads the merge snapshot as Git objects. It
runs built-in and design rules. Findings on unchanged lines are omitted.
A new path, including a rename, is treated as a new file. A change inside
a function may not surface a finding anchored to its unchanged definition.
Deleted files have no lines to annotate.

Each annotation includes the rule, severity and suggested fix. The check
emits up to ten distinct file/line/rule matches in report order. An incomplete
review fails the check. Findings are advisory and the existing full audit
still decides the quality gate.

## Quick start

```sh
# Audit a directory; fail on high-severity findings (the default threshold)
codeaudit /path/to/project

# Also require at least one test file and emit JSON
codeaudit /path/to/project --require-tests --format json

# Audit only Python files changed since a trusted base commit
codeaudit . --git-base origin/main --format sarif > audit.sarif

# Add independent engines and stricter design checks
codeaudit /path/to/project --engine ruff --engine bandit --engine mypy \
  --design-checks --fail-on medium
```

`python -m codeaudit` works the same way as the `codeaudit` command.

To see a failing run, copy the deliberately unsafe sample to a scratch
directory (do not run it) and audit it:

```sh
mkdir audit-demo
cp examples/unsafe_example.py.txt audit-demo/sample.py
codeaudit audit-demo        # 4 high findings, risk 100, exit code 1
```

## Exit codes

| Code | Status | Meaning |
| --- | --- | --- |
| 0 | PASS | No finding at or above the `--fail-on` threshold, and every input was analyzed. |
| 1 | FAIL | At least one finding at or above the threshold, even if other input was incomplete. |
| 2 | INCOMPLETE | No blocking finding, but some input, tool or evidence could not be verified. Also used for invalid options. |

### Audit history dashboard

Run this command after each change, using the same private directory outside the project:

```sh
codeaudit . --history-dir ../audit-history
```

Each invocation appends a SQLite record and prints the path of a new offline
HTML dashboard to stderr. Open that file to see the latest 20 observations
and expand the changes since the preceding run. Standard output retains its
selected format. No history is written unless requested.

Open the saved dashboard in a browser to search findings by rule, path or
message. Combine search with a severity filter and sort by severity in either
direction. Reset restores the original report order. The UTC date inputs
include both endpoints and filter only the 20 displayed runs. The verdict,
severity totals and comparison always refer to the original audit.

The trend table plots findings and findings per scanned file in run order.
Dates filter both the table and timeline. Each scale stays fixed to the
peak of the latest 20 runs. Incomplete observations show N/A, as do rates
with no scanned files. A change in file mix can affect both measurements.

Use **Print / Save PDF** and select your browser's **Save as PDF** destination.
The printed view includes the UTC range, search, severity, order and visible
rows. Open any collapsed comparison details you want to include. Review
paths, search terms and diagnostics before sharing. No upload is needed.

Dashboard controls run offline using a fixed script pinned by its SHA-256
digest in the page policy. Without JavaScript all findings and runs stay
visible. Standalone HTML reports without history remain script-free.

The series uses the resolved project path, scope and CLI audit options.
Loaded graph policy byte digests and pin verification status also identify
separate series, even if the policy path stays the same. Upgrading tools can
still change results within a series; start a new directory for such changes. Only
consecutive complete directory scans are compared. Git and incomplete runs
remain visible. Matching counts occurrences by rule, severity, file and
line. A moved line may appear as both new and no longer observed.

Use a trusted local folder. SQLite stores timestamps, counts, verdicts and
finding locations. HTML files include full audit diagnostics. Keep both
private. There is no automatic pruning. Archive or delete the directory
when you no longer need it. A history write error returns 2 unless blocking
findings already require 1. A committed observation remains if HTML creation fails.

### Offline HTML reports

The Harness self-test workflow automatically attaches the reports it produces
as `audit-html-<python-version>`. Download the artifact and open the HTML files
offline. The architecture and multi-engine audits use separate files. A skipped
step has no report.

For local runs, set `CODEAUDIT_HTML_DIR` to an existing private directory
outside the checkout. Each completed audit writes a unique UTF-8 report
and prints its location to stderr. Leave the variable unset to avoid file writes.

```sh
mkdir -p "$HOME/codeaudit-reports"
export CODEAUDIT_HTML_DIR="$HOME/codeaudit-reports"
codeaudit . --format json > audit.json
```

In PowerShell, create the directory first and set
`$env:CODEAUDIT_HTML_DIR = "$HOME/codeaudit-reports"`.
For a single named file, use `codeaudit . --html-report audit.html`.
This option takes precedence over the environment variable and requires a
new path in a trusted directory. Existing files are never overwritten.

The HTML report includes a **SOLID findings by principle** table with
observed SOL001–SOL010 counts by severity. It is also shown in history
dashboards and does not change with filters. Zero means none observed,
not that the principle passed or was checked. Incomplete evidence is
marked; architecture rules are counted separately from this summary.
Use `--design-checks` to enable the SOLID heuristics. No compliance score
is inferred and the CLI verdict is unchanged.

The refactoring review table shows up to ten files ranked by observed
ARC001–ARC003, DES001–DES003, DEBT001 and SOL001–SOL010 occurrence counts
in descending severity order (critical first, then high, medium, low),
with path as the tie-breaker. It is a review queue, not an effort estimate
or overall risk ranking. All findings and fixes remain in the full report;
partial evidence is marked and history filters leave the table unchanged.

The technical debt review table groups the same design-rule occurrences by
architecture, maintainability, parameter design and SOLID. For comparable
complete directory runs it shows new, unchanged and no-longer-observed
locations using the existing history comparison. Otherwise changes are N/A.
These are observed signals, not monetary debt or confirmed fixes.

The report uses the same findings and verdict as stdout. It includes paths
and diagnostics, so review it before sharing. A requested write failure
is reported on stderr and returns 2 on an otherwise passing audit.
Blocking findings still return 1. Invalid arguments do not produce a report.

Keep the CLI exit code as your CI gate. A JSON or SARIF file on its own does
not enforce anything.

The report also has a **risk score**: the sum of per-finding weights (low 5,
medium 15, high 35, critical 70), capped at 100. It is an uncalibrated triage
signal and does not affect the exit code. Because it is capped, it saturates
quickly: three high findings, or seven medium ones, already reach 100. A
PASS can therefore still show `risk=100/100` when many findings sit below the
`--fail-on` threshold. Compare finding counts by severity rather than the
score.

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| SEC001 | high | `eval` / `exec` |
| SEC002 | high | Shell execution (`os.system`, `os.popen`, `subprocess.getoutput`, `shell=True`, …) |
| SEC003 | high | Unsafe deserialization (pickle family, `marshal`, `shelve`, unsafe YAML loaders) |
| SEC004 | high | Disabled TLS verification |
| SEC005 | high | Hard-coded credentials (values are never copied into reports) |
| SEC006 | high | SQL passed to `execute` as an interpolated string |
| REL001 | medium | Broad `except` that silently passes |
| REL002 | medium | `assert` outside test files |
| PY001 | high | Syntax errors |
| QA001 | high | No test file found (only with `--require-tests`) |

Design (`ARC001`, `DES001`–`DES003`, `DEBT001`, `SOL001`, `SOL002`, `SOL003`, `SOL004`, `SOL005`, `SOL006`, `SOL007`, `SOL008`, `SOL009`, `SOL010`, `INT001`, `INT002`, `INT003`, `TST001`, `TST002`, `TST003`, `TST004`, `TST005`, `TST006`, `TST007`, `TST008`, `TST009`, `TST010`), module-graph
(`ARC002`, `ARC003`, `MOD001`; `INT004` with design checks), engine (`RUFF-*`, `BANDIT-*`, `MYPY-*`) and
dependency (`DEP-*`) rules are opt-in. See the full
[rule catalog](docs/rules.md).

Use `codeaudit . --design-checks` to review deep nesting, long signatures,
potentially separate class responsibilities, wide Python protocols and direct
local overrides adding required keyword-only arguments or reducing positional
or keyword argument capacity, or increasing required positional call constraints, or narrowing recognized builtin
input annotations or changing recognized return annotations incompatibly.
Review explicit type-dispatch chains as potential Open/Closed design smells,
and direct construction of selected infrastructure clients in inner layers
as a Dependency Inversion review signal. INT001 is the first deterministic
Code Intelligence rule: a statement following an unconditional return,
raise, break or continue in the same suite. It uses no model or network
and does not infer termination across compound statements. INT002 reviews
consecutive single-name literal assignments to the same local name in a
function or local loop body, without comparing across iterations or branches.
TST003 flags uncalled assertion methods such as `sender.assert_called_once`
inside recognized tests. Use `sender.assert_called_once()` to perform the check.
TST004 flags discarded exception contexts and simple tests that check an
exception only inside a final handler. Use `with pytest.raises(ValueError):`
or `with self.assertRaises(ValueError):` around the operation.
TST005 reviews self-comparisons such as `assert result == result` or
`self.assertEqual(actual, actual)`. Compare against an independent expectation;
intentional reflexivity tests may be valid.
TST006 reviews tests whose recognized checks are confined to a final conditional
branch after simple setup; confirm the precondition or verify both outcomes.
TST007 reviews simple early-return guards that may bypass later assertions;
require the precondition, verify the alternative outcome or explicitly skip.
TST008 reviews direct assertions protected by a silent `AssertionError` handler;
let failed assertions propagate or use an explicit expected-exception test.
TST009 reviews positive truth checks of guaranteed nonempty container literals,
such as `assert (condition, "message")`; use `assert condition, "message"` instead.
TST010 reviews literal operands that can mask a Boolean truth check, such as
`assert condition or True` or `assert condition or "message"`.
INT003 reviews direct mutable literal and comprehension defaults that can
share state across function calls. It does not infer whether sharing is intended.
With both `--design-checks` and `--graph-policy`, INT004 reviews modules with
at least eight distinct outgoing explicit local import edges.
These syntax-based signals guide review. They cannot certify SOLID compliance
or estimate remediation hours. At the default high threshold, these additional
signals affect the report and triage score without blocking a run.

For DES001–DES003, DEBT001, SOL001–SOL003, SOL007, SOL009 and INT003, suggestions include the
measurement at the reported location and a concrete review step. For example,
an eight-parameter signature prompts a comparison of arguments across call
sites. Only numeric measurements enter the recommendation templates. Review
suggestions in text, HTML, JSON (`remediation`) or SARIF
(`results[].properties.remediation`). The harness never edits audited files.

### LLM-assisted review foundation

The offline review contract aggregates allowlisted rule IDs, severity and counts
only. It validates a complete advisory ordering without accepting source text,
free-form model findings, patches or verdict overrides. An explicitly opt-in,
provider-neutral library boundary accepts bounded strict JSON responses and
returns an advisory-only status. The offline multi-provider review requires
unanimous, individually validated ordering from two to four configured
adapters, with a bounded call plan and cooperative time budgets. An offline
transport boundary requires an independently approved digest/route/cap,
reserves configured token and cost maxima, and reads bounded chunks from
an injected transport. No concrete model or external service is connected. See [LLM review model](docs/llm-review-model.md).

## Documentation

| Guide | Contents |
| --- | --- |
| [Usage](docs/usage.md) | All CLI options, directory and Git modes, engines, dependency and graph checks, output formats, CI setup |
| [Rule catalog](docs/rules.md) | Every rule, its severity, what it detects and known blind spots |
| [Architecture](docs/architecture.md) | Layers, modules, audit flow and extension points |
| [Security model](docs/security-model.md) | Trust assumptions, limits and what a PASS does and does not mean |
| [Sandbox threat model](docs/sandbox-threat-model.md) | Phase 3.1 plan contract and requirements before dynamic execution |
| [Adding a rule](docs/adding-a-rule.md) | How to add an AST rule or a verification engine |
| [Contributing](CONTRIBUTING.md) | Development setup, checks and pull request conventions |
| [Security policy](SECURITY.md) | How to report a vulnerability privately |
| [Changelog](CHANGELOG.md) | Release and development history |
| [Release readiness](docs/release-readiness.md) | Verified baseline, release scope and publication checklist |

## Scope and limitations

CodeAudit Harness is a **prototype review gate, not a security boundary or a
sandbox**. Its rules are syntactic heuristics. They can miss problems (dynamic
calls, indirect data flow) and flag legitimate code. A PASS means only that the
selected checks found nothing at or above the chosen threshold. It is not proof
that the code is correct, secure or well tested. Read the
[security model](docs/security-model.md) before using the harness on untrusted
code.

## Phase 3.1 — sandbox planning

The separate `codeaudit-sandbox-plan` command validates a digest-pinned image
reference and bounded resource policy, then prints a declarative plan. It does
not contact Docker, execute target code or produce a passing audit verdict.
See the [sandbox threat model](docs/sandbox-threat-model.md).

## Repository self-audit

CI retains the blocking built-in architecture gate and collects independent
Ruff, Bandit and Mypy evidence on each supported Python version. The multi-engine gate blocks incomplete evidence and high/critical findings;
medium/low findings remain visible. See
[architecture](docs/architecture.md#multi-engine-self-audit-gate).

## Dependency integrity

A separate CI workflow generates reviewable SHA-256-pinned verification
requirements for CPython 3.11–3.13 on Linux x86_64 and verifies their clean
installation. The first three reviewed verification locks are committed under `requirements/`
and required by repository CI and the release test stage. Local default and composite action installation, verification-stage build
backend installation, and other platforms are not yet locked.
See [contributing](CONTRIBUTING.md#dependency-lock-candidates).

## Build reproducibility candidates

A separate read-only-permission workflow resolves exact build-tool roots into
hash-checked CPython 3.12 Linux x86_64 candidates, builds wheel and sdist twice
from the same committed source in independent environments, checks metadata,
and compares SHA-256 digests. An explicit deterministic sdist packaging
step fixes archive metadata before validation, retaining the original archives.
Mismatches in the final distributions fail that workflow and preserve evidence. A committed build lock is now required for the final release packaging
stage; the same script runs on every push and PR without publishing. The
verification-stage editable installation's build backend is not yet locked. See [contributing](CONTRIBUTING.md#build-lock-and-reproducibility-candidates).

## Docker stopped-probe integration

A dedicated GitHub-hosted integration workflow provisions a fixed digest-pinned
Python fixture and checks real daemon prerequisites, never-started container
creation and cleanup. It does not execute target code or any container process,
and does not certify effective isolation. The stopped lifecycle was verified
in PR #38. Phase 3.3A verified strict daemon-reported configuration checks before
execution (PR #39). Phase 3.3B now has separate, successful CI-only fixed
synthetic runtime, OOM and cooperative timeout fixtures. These do not
authorize audited target execution.
See [sandbox threat model](docs/sandbox-threat-model.md#phase-32e--real-stopped-container-integration).

## Labeled AST benchmark

Run from a trusted checkout. The benchmark uses the 50 existing synthetic
fixtures plus 20 design and flow cases with design checks enabled. It never
executes fixture code. No LLM, external engine or network access is needed.

```sh
PYTHONPATH=src python tests/benchmark_evaluation.py --repeats 5 > before.json
# Run the same command on the candidate revision with the first report as input.
PYTHONPATH=src python tests/benchmark_evaluation.py --repeats 5 --baseline before.json > after.json
```

Use different output paths and keep the same fixtures on both revisions.
For revisions predating the benchmark, run the trusted benchmark scripts
against each revision's src directory via PYTHONPATH. Record the revision
alongside each report. Use only trusted local JSON baselines.

Each observation is a case and a rule ID. Repeated findings of the same rule
in a case count once. The universe includes all labeled and observed IDs.
A wrong ID contributes a false positive and a false negative. Reports include
per-rule and micro counts, precision, recall, F1, false positive and false
negative rates. Undefined ratios are null. Many negative pairs are unrelated
to the tested behavior. Inspect per-rule counts alongside aggregate rates.
These fixtures exercise known cases and cannot estimate real-world accuracy.

The runner warms up once and measures the median elapsed time for a full
pass including result collection. A separate pass records peak Python
allocations via tracemalloc, excluding native allocations outside the tracer.
All passes must agree. Exit codes are 0 for exact labels, 1 for mismatches
and 2 for invalid arguments or incompatible comparisons.

Deltas are current minus baseline. Baseline classification metrics are
recomputed from predictions. Schema, ordered fixture digest and rule universe
must match. Timing and memory deltas are null when Python version, platform,
machine architecture or repeat count differs. Use the same idle machine for
performance comparisons. No timing threshold affects the audit gate.
For unlabeled package throughput, see [benchmark_projects.py](scripts/benchmark_projects.py).

### Extended benchmark (500 cases)

Use `PYTHONPATH=src python tests/benchmark_evaluation.py --suite full` to
retain the original 70 cases and add 215 paired Python modules. The default
`core` suite keeps the original digest. Use the same suite for both sides of
a baseline comparison. Mismatches include the 1-based case number and path.

[Scenario definitions](tests/benchmark_scenarios.py) specify 43 named
edits independently of scanner output. Five cyclic offsets pair each edit
with ten distinct partners. Each positive module contains two labeled
behaviors with different rule IDs. Its matching control replaces both.
The 430 additional modules have distinct syntax trees but reuse edits.
The corpus is synthetic. Labels have no independent human adjudication.
Do not treat reused patterns as independent observations or split pairs
between training and evaluation.

The full report includes core and extension micro scores, each using its
own rule universe. The combined score uses the full universe. An exact
pair requires correct classification of both modules. The regression test requires all 215 pairs to match exactly, including
the ten combinations containing a loop-local overwrite.
No benchmark result changes the scanner's production verdict.

### Test Intelligence benchmark (500 cases)

Run the separate, versioned synthetic suite with design checks enabled:

```sh
PYTHONPATH=src python tests/benchmark_evaluation.py --suite test-intelligence --repeats 5 > test-intelligence.json
```

[Source fixtures](tests/benchmark_test_intelligence.py) define five pairs for
each of TST001–TST010 (50 pairs, 100 single-test cases). Two cyclic offsets
combine each pair with two different-rule partners. The 100 resulting mixed
groups exercise all four combinations of flagged/clean edits in separate
test functions within the same file (400 additional cases). The suite uses
the complete expected rule set, so an unexpected non-TST finding also counts
as a false alarm. The original 70-case `core` and 500-case `full` suites
remain unchanged.

The report includes single and mixed micro scores, exact single pairs and
exact four-case mixed groups. Each rule has 45 labeled positive and 455
negative case/rule observations before accounting for unexpected rule IDs.
All 500 source cases must match exactly in the unit-test regression gate.
The CI matrix also publishes the full JSON evidence with its audit artifacts.
No timing threshold or benchmark result changes the scanner's production
verdict.

These are deliberately authored, source-only examples whose expected labels
are defined without running the analyzer. They use documented rule scope,
not independent human adjudication or a representative real-world sample.
Because mixed cases reuse the 50 edits, they are not 500 independent
observations. The suite tests inter-function isolation but not every
within-function interaction, runtime test adequacy, coverage or mutation
effectiveness. Expected compiler warnings for the mistaken tuple assertion
fixture may appear on stderr; JSON is written on stdout.

### Real-project Test Intelligence calibration (9 files)

The separate [pinned public-source manifest](tests/benchmark_real_projects.json)
contains nine actual test files from packaging, Click and python-dateutil. The
three shortest direct `tests/test_*.py` files (byte size, path tie-break) were
selected in each project before running the scanner. Rule labels and rationales
were assigned through an AI-assisted source review before scanning; they are
**provisional, not independently human-adjudicated**. Do not combine them with
synthetic benchmark scores or treat the small convenience sample as representative.

Supply the exact files in a stable local directory arranged as
`<sources>/<project>/<path>`, using the repository and full commit identifiers
in the manifest. For example, a pre-existing local clone can supply a file
from the pinned revision without checking out or importing that project:

```sh
mkdir -p /tmp/calibration/packaging/tests
git -C /path/to/packaging show 219904a1428b96bf7031d11738dc45b42c241b2b:tests/test_musllinux.py > /tmp/calibration/packaging/tests/test_musllinux.py
# Supply the other eight files in the same way using the manifest.
PYTHONPATH=src python tests/benchmark_real_projects.py --sources /tmp/calibration > real-projects.json
```

The runner never downloads, imports or executes third-party test files, and none
of their source is vendored in this repository. It verifies SHA-256 and Git blob
identity, rejects missing, changed, oversized, symlinked or unparseable files,
and reports the manifest digest. Supply trusted, non-concurrently modified
local directories. The JSON output evaluates presence/absence of each of the
ten TST rules per file even when a rule has no positive labels. Other findings
are disclosed separately, not scored. A mismatch exits 1; invalid inputs
exit 2 without a partial score; exact agreement exits 0.

The initial calibration yielded 90 true-negative file/rule observations and
zero false positives against the provisional labels. There are no labeled
positive cases: precision and recall are undefined, and this is not evidence
of real-world detection sensitivity. File-level presence does not measure
line-level false positives, runtime test adequacy or defect severity. The next
step is independent human adjudication and a broader set with confirmed
positive and negative cases. This optional external calibration does not gate
CI or change production verdicts; offline runner unit tests cover its behavior.

### Historical upstream test fixes (11 paired revisions)

The [historical manifest](tests/benchmark_historical_fixes.json) is a separate,
line-level calibration of real Python test defects documented and repaired in
upstream commits from [FlyDSL](https://github.com/ROCm/FlyDSL/commit/fbc5f2de450f9f9f574a33dc14d8dfb4f613a4fc),
[HeTu](https://github.com/Heerozh/HeTu/commit/f651a6fe3785e29827dc9b8c7c7f8feaf819f2f3),
[gridmarthe](https://github.com/manlaya/gridmarthe/commit/0e9a4daa44c64bf6bb813a3147739fbbb477a2c4),
[AP-GUI](https://github.com/Scag95/AP-GUI/commit/64f58d115a6135b2d88e74b38f489ec13fb9d20d),
[Agentic-browser](https://github.com/applejuice093/Agentic-browser/commit/ebafb04256a76948315902fe76cac480cb7c13f3),
[purrf](https://github.com/Circle-Cat/purrf/commit/b974d104b718ee9284c5752a4ef090729f305481),
[bond-for_your_eyes_only](https://github.com/docxology/bond-for_your_eyes_only/commit/4ce78ec04a2be235ec36228b87e49c5ab8d99510),
[Asclexis](https://github.com/BrooklynD23/Asclexis/pull/565),
[verenigingen](https://github.com/nlvegan/verenigingen/pull/4221),
[pygeon](https://github.com/compgeo-mox/pygeon/pull/318)
and [Salt](https://github.com/saltstack/salt/pull/70872).
Each pair pins the fix commit and its parent, source paths, file hashes and
the target rule's exact expected line numbers. The upstream changes address
constant true assertions (TST001), placeholder tests (TST002),
uncalled assertion methods (TST003), unenforced expected exceptions (TST004),
self-comparison assertions (TST005),
conditional-only assertions (TST006), silent early returns (TST007),
always-true tuple assertions (TST009)
and literal-masked boolean assertions (TST010); line labels were derived from
the fix diffs and source review before running the analyzer, not from analyzer
predictions.
The label review is still provisional; this is not independent human adjudication.

To prepare all pinned files from existing trusted local Git repositories,
place each repository under `<repos>/<project>` using the manifest project
names. Git and the exact commit, tree and blob objects must already be
available locally (including the fix's first parent; a shallow or partial
clone may be insufficient). Then run:

```sh
PYTHONPATH=src python tests/benchmark_historical_sources.py \
  --repos /path/to/local-repos --sources /tmp/historical
PYTHONPATH=src python tests/benchmark_historical_fixes.py \
  --sources /tmp/historical > historical-fixes.json
```

The materializer uses raw Git object reads, checks commit hashes and the
first-parent relationship, requires regular Git file entries at each pinned
path, and verifies blob IDs, size, UTF-8 and SHA-256 before publishing the
complete directory. It ignores dirty worktrees, inherited Git overrides and
replacement refs. Git transport protocols are disabled; it does not clone,
fetch, check out, run upstream code, or install dependencies. Use only trusted
local Git repositories and a caller-controlled output parent without concurrent
writers. The output directory must not exist; failed validation leaves no
published source directory. The tool is opt-in and Git is required.

Alternatively, supply the original bytes under
`<sources>/<project>/<before|after>/<path>` using the manifest's respective
commit IDs, for example:

```sh
mkdir -p /tmp/historical/HeTu/{before,after}/tests
git -C /path/to/HeTu show 4c2cdaefb54d5ab2339dddd9a1c3b9bc7e39c403:tests/test_backend_session_basic.py > /tmp/historical/HeTu/before/tests/test_backend_session_basic.py
git -C /path/to/HeTu show f651a6fe3785e29827dc9b8c7c7f8feaf819f2f3:tests/test_backend_session_basic.py > /tmp/historical/HeTu/after/tests/test_backend_session_basic.py
# Supply the other ten pairs at their pinned revisions.
PYTHONPATH=src python tests/benchmark_historical_fixes.py --sources /tmp/historical > historical-fixes.json
```

The runner reuses the byte-verification and nonexecution safeguards of the
real-project calibration. It accepts conventional `test_*.py` and
`*_test.py` filenames under a `tests/` directory at any safe relative depth
(including monorepos). It compares exact target-rule line sets for both revisions and reports matched, missed and unexpected
lines, exact pairs and out-of-scope rule IDs. The per-rule summary includes only evaluated rules,
with unobserved rules explicitly listed as uncovered (not passing). Invalid
inputs, including unparseable source, fail closed. Exit 0 means exact
agreement for every pair; 1 means mismatch; 2 means invalid input. Compiler warnings for historic tuple assertions may
appear on stderr; JSON evidence is on stdout.

The expanded run matched all seventeen labeled defective lines, found no
unexpected target-rule lines, and passed all eleven before/after pairs
(TST001: 1 line in 1 pair; TST002: 1 line in 1 pair; TST003: 1 line in 1 pair;
TST004: 1 line in 1 pair; TST005: 1 line in 1 pair; TST006: 1 line in 1 pair;
TST007: 1 line in 1 pair; TST009: 8 lines in 3 pairs; TST010: 2 lines in 1 pair).
Only TST008 has no historical labels in this convenience sample.
The Salt fix makes a previously implicit expected exception mandatory; the
upstream mutation check uses a non-raising input to demonstrate the difference.
The pygeon fix changes silent success for inapplicable cases to explicit skips;
it does not imply every guarded early return is a defective test.
Unlabeled findings are not evaluated here. Do not infer general precision,
recall, accuracy or runtime adequacy from it, or combine these correlated
lines with other benchmark denominators. Python 2-only source and unrelated
assertion changes were excluded. Third-party source files are not vendored
or executed, and this opt-in calibration is not a production verdict or CI
gate; offline regression tests cover its runner.

### TST008 historical scope-boundary controls (opt-in)

The [scope-boundary manifest](tests/benchmark_tst008_boundaries.json) records
five selected handler lines in three public pre-fix files. They were
identified from upstream changes and complete pinned source before evaluating
the analyzer:

- [driftfork #27](https://github.com/driftfork/driftfork/pull/27): two
  silent broad `Exception` catches that masked test failures.
- [spec-kitty #6169](https://github.com/open-kitty/spec-kitty/pull/6169):
  two tuple handlers in helpers that re-raise with context.
- [Torch-FL #811](https://github.com/flagos-ai/Torch-FL/pull/811): a
  helper converts an assertion failure from an ordinary call into `False`.

These are outside the documented narrow TST008 contract, not necessarily
defect-free code. The first and third changes address real test integrity
issues. Keep this convenience sample separate from positive historical
fixes, general defect negatives and all precision/recall denominators.

Supply exact pre-fix bytes at `<sources>/<project>/<path>` from the
manifest's pinned commits (not the fix commits). For example, with a local
driftfork clone:

```sh
mkdir -p /tmp/tst008-boundaries/driftfork/tests
git -C /path/to/driftfork show 475f072c9ff46d0465e527607624438dc4e184ed:tests/test_loader_watch.py > /tmp/tst008-boundaries/driftfork/tests/test_loader_watch.py
# Supply the two other files at the specified commits and paths.
PYTHONPATH=src python tests/benchmark_tst008_boundaries.py \
  --sources /tmp/tst008-boundaries > tst008-boundaries.json
```

The runner verifies blob and SHA-256 hashes, parses without executing source,
and confirms that every selected control line is an exception handler.
It compares only the selected lines against TST008, keeping other-rule IDs
and unreviewed TST008 lines separate. Exit 0 means no selected control was
reported as TST008, 1 means a selected control was reported, and 2 means
invalid input. All five selected lines were excluded as intended in the
initial run; REL001 findings occurred in the driftfork file. This result
does not establish specificity, prove defect absence, or add a historical
positive TST008 case. Independent review remains pending.

### Independent historical label review (opt-in)

The separate review utility creates a **label-blind** form for every pinned
revision, without provisional expected lines, fix rationales, before/after
markers, or analyzer predictions. It verifies both source hashes and uses
commit-sorted revision identities rather than phase order. The form binds the
manifest and [rule definitions](docs/rules.md) by SHA-256. No upstream code
is executed, and source bytes are not embedded in the form.

```sh
PYTHONPATH=src python tests/benchmark_historical_review.py \
  --sources /tmp/historical > review-form.json
```

Give each independent reviewer an untouched copy of the form and the exact
version of `docs/rules.md` (verify its hash). For each record, retrieve the
specified public repository's source at the exact `commit:path`, verify the
Git blob ID and SHA-256, then inspect the whole file against the specified
rule's documented scope. Do not share the historical manifest, fix diffs,
provisional labels, analyzer findings, or other reviewers' responses before
label submission. The commit metadata is visible and may reveal chronology;
this is label blinding, not guaranteed phase blinding.

- Enter a reviewer ID (a pseudonym is sufficient) and set
  `attests_independent` to true only if the reviewer worked independently.
- Set every revision's `lines` to sorted, unique, 1-based finding lines
  (not necessarily the changed lines). Use the reported construct's line:
  function definition for TST002, guard for TST006/TST007, handler for
  TST008, terminal try or discarded call for TST004, assertion or method
  expression for the remaining rules. Use `[]` if no in-scope defect is
  present; use `null` if undecidable and explain why.
- Provide a nonempty `rationale` for each revision, including negative and
  undecidable judgments. Do not modify revision identities, ordering, or hashes.

After all independent submissions have been collected, compare each returned form:

```sh
PYTHONPATH=src python tests/benchmark_historical_review.py \
  --sources /tmp/historical --review completed-review.json > review-agreement.json
```

Exit 0 means every revision's submitted lines match the provisional lines;
exit 1 means disagreement or undecidable judgments; exit 2 means invalid,
incomplete, stale or modified input. The comparison reports reviewer-only
and provisional-only lines, and separates undecidable revisions from both
agreement and disagreement. It neither runs the analyzer nor modifies the
manifest. Agreement is **not** an accuracy estimate, and the tool cannot
verify reviewer identity or actual independence: attestation is self-reported.
Resolve disputes with a separate reviewer before changing labels or claiming
adjudication. No independent reviews are supplied by this repository.

For two or more independent submissions, repeat `--review` to create a
panel report against the same source snapshot:

```sh
PYTHONPATH=src python tests/benchmark_historical_review.py \
  --sources /tmp/historical \
  --review reviewer-a.json --review reviewer-b.json > review-panel.json
```

The panel accepts 2–20 complete forms, rejects duplicate reviewer IDs
(ignoring surrounding whitespace and case), and validates every form before
reporting. It preserves every judgment and rationale. Each revision receives
one mutually exclusive state:

- `unanimous_agreement`: every reviewer gives the same exact lines as the provisional label.
- `unanimous_disagreement`: all reviewers give the same exact lines, but they differ from the provisional label.
- `conflict`: at least two decided judgments give different line sets, even if other reviewers are undecidable.
- `undecidable`: no conflicting decided line sets, but at least one reviewer cannot decide.

Exit 0 requires unanimous agreement on every revision, exit 1 flags any
other state for follow-up, and exit 2 rejects invalid input without emitting a
partial report. No majority vote, imputation, automated label promotion, or
accuracy estimate is produced. Unanimity does not establish actual reviewer
independence or correctness; resolve conflicts and differing labels separately.

### Combined calibration evidence (opt-in)

Run the four existing Test Intelligence evaluations in a single command
after preparing their respective external source directories as described
above:

```sh
PYTHONPATH=src python tests/benchmark_calibration_bundle.py \
  --real-sources /tmp/calibration \
  --historical-sources /tmp/historical \
  --boundary-sources /tmp/tst008-boundaries \
  --repeats 1 > calibration-bundle.json
```

The bundle recomputes the full synthetic Test Intelligence suite, file/rule
real-project calibration, historical line-level evaluation, and TST008
scope-boundary controls. It retains the four complete reports (including
their corpus or manifest SHA-256 digests), the rule-document digest, individual
agreement results, uncovered historical rules and unreviewed boundary lines.
It does not read precomputed reports, pool denominators, calculate an overall
precision or accuracy, or claim independent human review. Agreement is with
authored or provisional labels, not proof of real-world effectiveness.

Exit 0 means all four suites match their respective expected labels; exit 1
means one or more suites disagree; exit 2 means invalid input, with no partial
JSON report. The scope-boundary runner scores only the selected control
lines; unreviewed lines remain separately disclosed. This is an opt-in
calibration report, not a production quality gate or a CI prerequisite.

## Mutation testing for maintainers

From a trusted checkout with Python 3.11–3.13, run
`python -I -B -S scripts/mutation_review.py > mutation.json`.
The default target is CodeAudit's own `review_evidence.py` and the default suite
is `tests.test_review_evidence`. No project paths or test commands are accepted.
This developer tool executes trusted Python in temporary copies. Interpreter
isolation and a timeout do not sandbox untrusted code. The audit CLI does
not invoke this tool or execute candidate projects.

A clean baseline and identical test IDs are required. By default each fresh copy
changes one simple same-line comparison (strict versus inclusive boundary
or equality versus inequality). Parenthesized or complex gaps can be skipped.
The plan is capped at 64 sites and each worker has a 10-second timeout.
The JSON includes source hashes, 1-based lines and UTF-8 byte columns,
operator edits, test IDs and counts. Assertion failures and unexpected
ValueError or KeyError originating in the target count as detected changes.
Other errors, skips, worker failures or changed test selection invalidate
the score. Exit codes are 0 for all detected, 1 for survivors and 2 for an
incomplete run. This optional measurement does not affect the audit gate.

The initial 14-test suite detected 7 of 17 variants. Four more tests raised
that to 15 of 17. The current suite detects 16 of 17.
At exactly 10,000 excluded items, a positive evidence count forces rejection.
The stricter mutation rejects earlier and changes the diagnostic from a total
overflow to an invalid request bound. The boundary test checks this distinction.
The remaining mutation changes the rule ID limit from eight to seven. All 42
current IDs have at most seven characters. Keep this survivor in the denominator
and reassess when adding an eight-character ID. The score describes only this test suite
and operator set, not repository-wide coverage.

### Extended mutation run

Run `python -I -B -S scripts/mutation_review.py --extended > extended.json`
for a version 2 report. The default command retains the version 1 comparison
report. The extended runner applies the same fixed file list, timeout and
64-site total limit. Each variant starts from the unchanged source.

- Arithmetic swaps addition with subtraction and multiplication with division,
  including augmented assignments. It skips obvious nonnumeric literals and
  complex operator gaps. Operand types are not inferred.
- Logical edits toggle one `and` or `or` token at a time. Grouping may change
  with operator precedence. Gaps containing comments are skipped.
- Conditional edits negate one complete `if`, `elif` or conditional expression
  guard, preserving the branches. The report omits guard text.

The `by_family` field separates comparisons from the three new groups.
An inconclusive result leaves the affected family and overall score null.
With the 25-test suite, 16 of 17 comparisons, all 3 arithmetic edits, all
18 logical edits and all 14 conditional edits were detected. The single
comparison survivor remains visible. Both commands therefore exit 1.
Compare results only for matching inputs, test suites and operator sets.

### Additional offline targets

Run each fixed suite separately. Each command uses the extended operators,
version 2 report and the same timeout and mutation limit per target.

```sh
python -I -B -S scripts/mutation_review.py --extended budget
python -I -B -S scripts/mutation_review.py --extended verdict
python -I -B -S scripts/mutation_review.py --extended solid
python -I -B -S scripts/mutation_review.py --extended ast
python -I -B -S scripts/mutation_review.py --extended quality
```

The budget suite exercises provider counts and time limits in review_budget.py
(12/12 detected). The verdict suite checks threshold equality and the precedence
of blocking findings over incomplete evidence in models.py (3/3 detected).
These commands accept only built-in profiles. No project paths are accepted.

The solid profile checks explicit client construction and alias resolution
in dip_rules.py (4/4). The ast profile covers mutable defaults in
semantic_rules.py (3/3). The quality profile mutates only the top-level
maintainability_violations function in design_rules.py (7/7), including
nesting and parameter boundaries. All run on parsed fixtures. These selected
checks do not measure every SOLID rule or the entire analyzer.

### Mutation dashboard

The Mutation dashboard workflow runs on pushes and manual dispatch. Its job
summary lists detected and surviving mutations. Download the
`mutation-dashboard` artifact for the offline HTML audit of `src`, six
detailed JSON reports and a compact `summary.json`. The combined rate divides
all detections by all mutations. Survivors remain visible without failing the
measurement. An incomplete profile suppresses the combined score and fails
the measurement step while preserving available reports.

To reproduce this on a trusted CodeAudit checkout, choose a fresh output
directory and run:

```sh
python -I -B -S scripts/mutation_dashboard.py ../mutation-results
PYTHONPATH=src python -m codeaudit src --history-dir ../audit-history \
  --mutation-summary ../mutation-results/summary.json
```

The optional summary also works with `--html-report FILE`. Supply the summary
from the intended revision. The CLI displays these external pilot counts
without verifying their origin or using them to decide the audit verdict.

### Mutation regression alerts

After collecting a dashboard run, execute
`python -I -B -S scripts/mutation_regression.py ../mutation-results`.
The push and manual workflows run this automatically. The six-profile reference in
`config/mutation-baseline.json` comes from [Actions run 52588640521](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/52588640521)
at `b989d71a9950912ae5c5ddb99eddee904f1a7d81` (81/82 detected).
The evidence profile still detects 51 of 52 mutations. Extracting row validation
moved the rule ID length survivor from zero-based index 22 to 25.
The other five profiles are unchanged.

Summary version 2 requires all six profiles.
HTML rendering still accepts version 1 reports with the original three.

Each profile compares the target path, target content hash and ordered
operator locations and edits. Test changes are allowed. Actions warns for
each previously detected edit that now survives, even if another detection
offsets the loss. A different plan triggers a review warning with a separate
lower-rate flag when applicable. Incomplete results fail the measurement
and cannot generate a reference candidate. Regression warnings are advisory.

The artifact includes `regression.json` with zero-based mutation indices.
Complete runs also produce `candidate.json`. After reviewing any new survivors
and plan changes, maintainers can replace the reference with that candidate
in a reviewed change and update the source run above. CI never updates the
reference automatically.

## Roadmap

- Isolated test execution with restricted network, resource limits, hidden
  acceptance tests, coverage and mutation testing.
- Semantic checks for generated code (hallucinated APIs), an evidence-backed
  independent reviewer and false-positive adjudication.
- Independently adjudicate and broaden the provisional real-project calibration,
  including confirmed real-world positive cases for additional TST rules.
- Hardening for teams: signed reports, immutable policy and audit logs.

## License

CodeAudit Harness is released under the [MIT License](LICENSE).

The locked release build uses the committed CPython 3.12 Linux x86_64
build profile, compares both independent package sets, and smoke-tests
installation of the final wheel and normalized sdist. The publishing job
receives only the compared final distributions after all checks succeed.

The fixed runtime probe observes selected Linux kernel-reported isolation
controls for one trusted, digest-pinned fixture on a disposable GitHub-hosted
Linux VM. It does not run audited source or certify general runtime isolation.

PRs #40–#45 verified twelve fixed runtime control groups, including filesystem,
IPv4, CPU and PID behavior, plus separate OOM and cooperative timeout
termination probes and verified cleanup on hosted CI. These are bounded
synthetic acceptance tests, not authorization to run audited code.

### Phase 3.4A — isolated test contract

The new non-executing domain contract binds a test request to a sandbox
policy, target snapshot digest, trusted suite digest and positive expected
case count. The pure application assessor classifies consistent reported
results as reported-pass, reported-fail or incomplete. Missing safety
evidence, identity drift, skipped cases, count or exit-code mismatch,
timeout and OOM cannot produce a reported pass. No execution adapter is
registered, no target code is run, and neither runtime verification nor
the static quality gate is granted by this assessment. The contract and
later preparation layers are covered by the passing regression suite.

### Phase 3.4B — bundle integrity

The merged contract adds separate immutable Python-only target and test-suite
inventories, deterministic versioned SHA-256 digests and exact request
matching. Suite hashes bind the expected case IDs as well as file paths and
bytes. This is content consistency against an independently trusted request,
not authentication of its origin. It performs no filesystem I/O or target
execution.

### Phase 3.4B.2 — private bundle materialization

The Linux-only staging adapter prepares target and suite bytes in private
temporary directories, rejects unexpected entries, links and metadata drift,
and rechecks both content digests against the request. It is used by the
non-executing isolated preflight library, not wired to a runtime mount or
CLI. No target code runs.

### Phase 3.4B.3 — pinned run approval

The pinned manifest matcher checks a bounded, exact-schema approval against
an independently supplied protected SHA-256 pin, then matches the complete
sandbox policy, target and suite digests and case count to the candidate and
actual bundles. Approval matching does not grant execution authorization.

### Phase 3.4B.4 — registry and single-host replay claims

The [pinned registry](docs/approval-trust-store.md) checks active,
non-revoked entries against a caller-supplied time, and the
[single-host claim ledger](docs/approval-replay-ledger.md) explicitly
records exact manifest claims. Stale registry snapshots, privileged
modification, rollback and distributed replay are not solved. Signer
authentication and protected trust provisioning are outside this release
scope.

### Phase 3.4C.1 — isolated preparation observation

The [non-consuming preflight](docs/isolated-preflight.md) composes registry
matching, private staging, read-only daemon/image prerequisites, staged
byte revalidation and cleanup. It is library-only and does not authorize,
mount, discover, import or execute target tests. The merged regression
suite covers this composition with fakes; real CI exercises separate fixed
synthetic Docker probes, not this end-to-end target handoff.
