# v0.3.0 release readiness

## Scope

The planned alpha release provides the deterministic static Python audit gate,
including committed Git comparison, opt-in architecture and test-quality
checks, Code Intelligence, JSON/SARIF/offline HTML reports and the composite
GitHub Action. Offline review contracts and non-executing isolated preparation
are included as library foundations, not live model or dynamic execution
features. No audited target code is imported or executed.

The last published GitHub release observed during preparation was
[v0.2.0](https://github.com/ipekgulsencelik/code-audit-harness/releases/tag/v0.2.0).
The v0.3.0 release has since been published and verified on 2027-01-02.
The historical baseline below is preserved; the final release commit and
distribution digests are recorded separately in [Verified publication](#verified-publication).

## Verified pre-release baseline

The evidence below refers only to
`4be725d410eb67165a7adbbde3577b711b2d4f5f` (merged [PR #156](https://github.com/ipekgulsencelik/code-audit-harness/pull/156)),
tree `2d7e01e2137ba6d1be70364eb1ed7318f6609419`, verified on 2027-01-01.
The PR had eight successful push/PR workflows and a completed Codex
review on its exact head with no findings. After merge, these eight main
workflows also completed successfully:

| Evidence | Main workflow |
| --- | --- |
| Python 3.11–3.13 regression suite, Test Intelligence benchmark, builtin/graph and multi-engine gates | [Harness self-test](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/53153120256) |
| Matching locked builds, clean wheel and offline sdist smoke installations | [Locked release build self-test](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/53153120278) |
| PASS, FAIL and INCOMPLETE action behavior | [GitHub Action self-test](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/53153120262) |
| Fixed mutation profiles and regression check | [Mutation dashboard](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/53153120232) |
| Supported disposable-host fixed container lifecycle | [Stopped probe](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/53153120258) |
| Selected runtime isolation controls on a trusted fixed fixture | [Runtime probe](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/53153120337) |
| Bounded fixed OOM fixture | [OOM probe](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/53153120226) |
| Bounded cooperative timeout fixture | [Timeout probe](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/53153120286) |

Local corroboration of that tree: 1,227 tests (1,224 passed, 3 skipped),
208 Python files in the builtin and graph self-audit, zero findings and
risk score 0. All three labeled synthetic suites (70, 500 and 500 cases;
the full suite includes the core suite) had exact rule labels (micro
F1 = 1). This is synthetic regression evidence, not an estimate of
real-world accuracy, formal SOLID compliance or a proof of defect absence.
The fixed Docker checks do not certify general runtime isolation.

### Distribution evidence

The locked-build artifact was downloaded and checked against its published
artifact SHA-256. Its recorded source commit matches the baseline above,
and the SHA-256 digests of the actual first and second distributions match
the archived comparison report:

| Distribution | SHA-256 |
| --- | --- |
| `codeaudit_harness-0.3.0-py3-none-any.whl` | `583d64cebf667667289b41a85ed5204bcf5ddae0f780ec5fcc371d8d81b466de` |
| `codeaudit_harness-0.3.0.tar.gz` | `e3f4e60b6788e3a9a4287039d71a95cb78b0dc3bd683fefd8636e5ebea1b795d` |

Both distributions contain the exact 91 source Python modules from the
baseline. A separate local venv installed the verified wheel using
`--no-index --no-deps`, passed `pip check`, reported version 0.3.0,
displayed help for both console commands and returned exit codes 0, 1
and 2 for safe, flagged and missing-root fixtures. The locked sdist
installation was verified by the main CI workflow, not repeated locally.
These hashes apply only to the baseline: documentation changes or any other
new commit require a new locked build and fresh hashes.

## Publication checklist

Do not publish from this historical baseline record alone. For the final
reviewed release commit:

- [x] Confirm the intended release scope, exact main SHA and matching package
  version in `pyproject.toml` and `src/codeaudit/__init__.py`.
- [x] Verify all applicable push and PR workflows, exact-head independent
  review and resolved review threads on the final change.
- [x] Review newly generated locked-build evidence and matching distribution
  SHA-256 hashes; confirm wheel/sdist clean installs and CLI smoke tests.
- [x] Have the maintainer confirm the protected `pypi` environment and
  PyPI trusted-publisher configuration. The rehearsal does not test OIDC
  publication or permission to publish.
- [x] With explicit maintainer approval, prepare the v0.3.0 release notes,
  verify the exact version tag points to the reviewed commit, and publish
  the GitHub release. Publishing triggers the PyPI workflow; do not
  manually upload unverified distributions.
- [x] Verify the actual publication workflow and published metadata, then
  smoke-install the published version and verify the release/action ref.
  Only then record the release date and switch documentation to the new
  published version. A failed or partial publication is not success.

The release workflow enforces tag/version agreement, locked verification
dependencies, tests, multi-engine audit, compared distributions and a
separate trusted-publishing job. The rehearsal deliberately does not
trigger that job. Editable verification-build backend, composite action
installation and additional platform lock coverage remain separate
reproducibility work.

## Verified publication

On 2027-01-02, with explicit maintainer approval, the
[GitHub v0.3.0 release](https://github.com/ipekgulsencelik/code-audit-harness/releases/tag/v0.3.0)
was published from exact main commit
`23cf7d30c6e48591037e5b2ac6a46a835941e6fc` (merged documentation PR #157).
The tag's Git ref and release target both resolve to that commit; its
`action.yml` blob matches the tagged ref. The package and source version
are 0.3.0. All eight main push workflows and all four PR #157 workflows
passed; the PR's exact-head independent Codex review completed with no
findings or unresolved findings.

The dedicated GitHub `pypi` environment was configured to allow `v*` tags
and matched the PyPI trusted publisher. The
[Release to PyPI workflow](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/53306773033)
completed successfully: tag/version agreement, 1,227 regression tests,
static and multi-engine audit, two reproducible locked distribution builds,
clean wheel and sdist smoke installations, and Trusted Publishing.

The [published PyPI package](https://pypi.org/project/codeaudit-harness/0.3.0/)
lists both distributions with Trusted Publishing and provenance for the
exact release commit. The published wheel and sdist were downloaded
independently; their actual SHA-256 digests match the two locked builds
recorded in the release workflow:

| Published distribution | SHA-256 |
| --- | --- |
| `codeaudit_harness-0.3.0-py3-none-any.whl` | `aca7ebca078bf26d5e77ceef7fb0c7b2232d832c948ee3b479c0828b253b964c` |
| `codeaudit_harness-0.3.0.tar.gz` | `21ff76e6368820982ce8420b084ba313841afa31a0a7420aab2de66156fbe522` |

A separate clean Python 3.12 environment installed the downloaded PyPI
wheel with `--no-index --no-deps`, passed `pip check`, reported 0.3.0,
displayed help for `codeaudit` and `codeaudit-sandbox-plan`, and returned
exit codes 0, 1 and 2 for safe, flagged and missing-root fixtures.
The sdist clean installation was verified by the release workflow, not
repeated locally. This is release verification, not assurance of absence
of defects, generalized runtime containment, or real-world rule accuracy.

## Deferred capabilities

At the baseline, security PRs #51–53 and the local llama.cpp advisory PR #72
were open and excluded from the release scope. They require separate
current-base review and CI; do not infer their features from a release of
main. Signed approvals, protected trust provisioning, distributed replay
resistance, a real target runtime handoff and a live LLM adapter are not
provided by this release. Keep target execution disabled; a successful
static audit or synthetic fixture is not execution authorization.
