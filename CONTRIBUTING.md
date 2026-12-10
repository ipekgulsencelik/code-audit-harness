# Contributing

Thank you for helping improve CodeAudit Harness. This guide covers the
development setup, the checks a change must pass and the pull request
conventions.

## Development setup

Python 3.11 or newer is required. CI tests 3.11, 3.12 and 3.13.

```sh
git clone https://github.com/ipekgulsencelik/code-audit-harness
cd code-audit-harness
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -e ".[verification]"
```

The `verification` extra installs the pinned Ruff, Bandit, mypy and pip-audit
versions. The engine integration tests are skipped without it.

## Checks

Run the same checks as CI before you open a pull request:

```sh
python -m unittest discover -s tests -v
codeaudit . --require-tests --fail-on high
codeaudit . --require-tests --fail-on high --format sarif > audit.sarif
```

The harness audits itself. Any high finding in `src/` or `tests/` fails CI.

## Design principles

Every change must keep these properties:

1. **Never execute target code.** No import, `exec` or subprocess that loads
   or runs the audited project, its configuration, its plugins or its
   dependencies.
2. **Fail closed.** If evidence is missing, ambiguous or malformed, report an
   error (INCOMPLETE) rather than a pass. Validate external tool output
   strictly.
3. **Keep reports safe.** Never copy source lines, literal values or raw tool
   messages into findings. Escape anything that reaches a terminal.
4. **Respect the layers.** `domain` and `application` stay free of I/O and
   import only inward (enforced by `tests/test_architecture_boundaries.py`).
   Concrete filesystem, Git and process access belongs in `infrastructure`.
   See [architecture](docs/architecture.md).
5. **No runtime dependencies.** The core uses only the standard library.
   Optional tools go in the `verification` extra with exact pins.
6. **Stay deterministic.** The same input must produce the same report, in the
   same order.

## Tests

- Add regression tests for every behavior change, covering both the detected
  and the safe variant.
- Keep risky code samples inside string literals, so the self-audit does not
  flag the test files.
- Use fakes (`MemorySource`, fake runners and readers) instead of network
  access. The live PyPI advisory lookup is never called in tests.
- Mark tests that need optional tools or `git` with `unittest.skipUnless`.

To add a rule or an engine, follow [adding a rule](docs/adding-a-rule.md).

## Pull requests

- Branch from `main` with a descriptive prefix: `feature/…`, `fix/…`,
  `refactor/…` or `docs/…`.
- Write commit messages in the
  [Conventional Commits](https://www.conventionalcommits.org/) style:
  `feat: …`, `fix: …`, `refactor: …`, `docs: …`, `test: …`.
- Keep each pull request focused. Describe what changed, why, how you tested
  it, and any change to rules, severities, exit codes or CLI options.
- Update the documentation and add an entry under `Unreleased` in
  [CHANGELOG.md](CHANGELOG.md) for any user-visible change.
- CI must be green before merge.

## Reporting security issues

Do not open a public issue for a vulnerability in the harness. Report it
privately as described in [SECURITY.md](SECURITY.md). See the
[security model](docs/security-model.md) for what is in and out of scope.

## Dependency lock candidates

Use the separate `Dependency lock candidates` workflow for a reviewed
verification dependency refresh. It derives roots from `pyproject.toml`,
resolves wheel-only reports for CPython 3.11–3.13 on Linux x86_64, then
verifies hash-checked installs. Download each successful artifact and
review its report, candidate requirements and verification marker. Do not
commit synthetic fixture hashes or automatically promote fresh resolution
results. The first reviewed locks are committed under `requirements/`. CI and the
release test stage install them in a clean virtual environment using
`--require-hashes`; no unlocked fallback is allowed. Local development
commands above and the composite action remain unchanged. Build and non-Linux
lock targets are separate future work.

For a matching Linux x86_64 CPython environment, select the committed lock
with `python -m scripts.check_dependency_lock` and install it in a clean
virtual environment with `python -m pip install --require-hashes --only-binary=:all: -r <lock>`.
Install the trusted local project separately with `--no-deps` and run
`python -m pip check`. Build-system dependencies are not yet hash-locked.

## Build lock and reproducibility candidates

The `Build lock and reproducibility candidates` workflow uses the exact build
profile in `requirements/build-roots.txt`. It resolves PyPI wheel digests via
pip report v1, verifies the resulting candidate by installing into two fresh
virtual environments with `--require-hashes`, and builds both distributions
from separate copies of the same `git archive` source with build isolation
disabled. `SOURCE_DATE_EPOCH` is the commit timestamp; timezone, locale and
Python hash seed are fixed. Before checking both package sets with Twine, each independent build
normalizes its own sdist archive metadata using `scripts/normalize_sdist.py`.
Original sdists remain in the artifact; file payloads and ordinary permission
modes are preserved. The final wheel and sdist bytes are then compared using
raw SHA-256 digests, without comparison-time rewriting. Evidence is
uploaded even on failure. A non-matching wheel or sdist fails the comparison.
Review the package inventory, archive provenance, metadata and comparison
report before adopting a build lock. The profile's versions are selected
candidate pins, not a vulnerability assessment. This candidate workflow neither publishes packages nor automatically
changes the release lock. The reviewed initial build lock is committed.

## Locked release build

`bash scripts/build_locked_distributions.sh` is shared by the release job
and the non-publishing `Locked release build self-test` workflow. It validates
the committed build profile, installs wheel hashes in two fresh environments,
uses the commit archive and fixed source epoch, normalizes each sdist, checks
metadata, and compares both final package sets. The final wheel is installed
in a fresh venv and the final sdist in a locked build venv with no dependency
resolution or index access. CLI smoke checks must succeed before a distribution
path is exposed. The CI script requires GitHub runner temporary/output paths.
Only final release packaging is covered by this build lock; editable test
installation still uses a separately resolved build backend. Refresh the
build lock via a reviewed candidate workflow, not an unlocked fallback.
