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
The source version and package metadata are 0.3.0. This record is not a release
tag, publication approval or claim that the package exists on PyPI.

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

- [ ] Confirm the intended release scope, exact main SHA and matching package
  version in `pyproject.toml` and `src/codeaudit/__init__.py`.
- [ ] Verify all applicable push and PR workflows, exact-head independent
  review and resolved review threads on the final change.
- [ ] Review newly generated locked-build evidence and matching distribution
  SHA-256 hashes; confirm wheel/sdist clean installs and CLI smoke tests.
- [ ] Have the maintainer confirm the protected `pypi` environment and
  PyPI trusted-publisher configuration. The rehearsal does not test OIDC
  publication or permission to publish.
- [ ] With explicit maintainer approval, prepare the v0.3.0 release notes,
  verify the exact version tag points to the reviewed commit, and publish
  the GitHub release. Publishing triggers the PyPI workflow; do not
  manually upload unverified distributions.
- [ ] Verify the actual publication workflow and published metadata, then
  smoke-install the published version and verify the release/action ref.
  Only then record the release date and switch documentation to the new
  published version. A failed or partial publication is not success.

The release workflow enforces tag/version agreement, locked verification
dependencies, tests, multi-engine audit, compared distributions and a
separate trusted-publishing job. The rehearsal deliberately does not
trigger that job. Editable verification-build backend, composite action
installation and additional platform lock coverage remain separate
reproducibility work.

## Deferred capabilities

At the baseline, security PRs #51–53 and the local llama.cpp advisory PR #72
were open and excluded from the release scope. They require separate
current-base review and CI; do not infer their features from a release of
main. Signed approvals, protected trust provisioning, distributed replay
resistance, a real target runtime handoff and a live LLM adapter are not
provided by this release. Keep target execution disabled; a successful
static audit or synthetic fixture is not execution authorization.
