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
