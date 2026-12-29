# Multi-engine self-audit review

## Evidence reviewed

PR #32, commit `e1f41adb3d045aa6e4fe693014d19a8dfbdea726`,
[CI run 48609611805](https://github.com/ipekgulsencelik/code-audit-harness/actions/runs/48609611805).
All three Python versions reported 288 passing tests, complete engine
evidence, two high Mypy findings, ten medium Bandit B108 findings, seventeen
low Bandit findings and twenty-four medium design-complexity findings.
Ruff and module-graph reported no findings. The combined audit was FAIL.
The following review is scoped to this evidence and is not an allowlist.

## Bandit review

| Rule and count | Reviewed locations in this commit | Assessment |
| --- | --- | --- |
| B108 (1) | `docker_plan.py:38` | Fixed container tmpfs destination and options; not a host file opened by the harness. Runtime mount enforcement still needs verification. |
| B108 (1) | `docker_stopped_probe.py:87` | Uses TemporaryDirectory to create a private unique directory under the trusted worker's system temporary directory. Not a predictable filename. Requires a trusted disposable worker and independently verified cleanup. |
| B108 (8) | `test_docker_plan.py:12,45,65,66,71` (multiple findings on some lines) | Path literals are inputs or expected outputs of a pure argv builder. They do not create those filesystem paths. |
| B404 (7) | Docker transport, Git reader, local process runner, and four test modules | Subprocess import is required for these adapters or trusted fixtures; review actual call sites instead of removing the import. |
| B603 (1) | `docker_transport.py:67` | Explicit executable, isolated client configuration, fixed local socket, no shell, bounded stdout and timeout. Private primitive still relies on trusted callers and daemon. |
| B603 (1) | `git_reader.py:37` | Resolved Git executable, argument vector, shell disabled and timeout. Trusted PATH and local Git metadata remain requirements; output is not memory bounded. |
| B603 (1) | `process.py:23` | Trusted interpreter, isolated Python mode, argument vector, shell disabled and timeout. No OS isolation; arbitrary inherited non-tool environment variables and unbounded captured output are residual risks. |
| B603 (5) | `test_action_wrapper.py:57`, `test_docker_transport.py:105,111`, `test_git_scan.py:26`, `test_review_fixes.py:234` | Calls run trusted harness or fixed synthetic fixtures in tests, not submitted code. Git fixtures now resolve the executable before invoking it. |
| B607 (2) | `test_git_scan.py:26`, `test_review_fixes.py:234` | Previously invoked Git by bare command name. Updated both to resolve an absolute executable path from the trusted environment before use. |

Rule definitions: [B108](https://bandit.readthedocs.io/en/1.8.3/plugins/b108_hardcoded_tmp_directory.html),
[B603](https://bandit.readthedocs.io/en/1.8.3/plugins/b603_subprocess_without_shell_equals_true.html),
[B607](https://bandit.readthedocs.io/en/1.8.3/plugins/b607_start_process_with_partial_path.html).

## Next verification requirements

- Separate the two typed stacks in the graph traversal and re-run Mypy
  under all three Python versions; the fix is not verified until CI passes.
- Re-run Bandit to verify the two Git fixture changes. Do not change rule
  severities, insert nosec annotations, or hide temporary path literals.
- Harden production process output and environment bounds before extending
  the trust model. Git metadata and the Docker daemon remain trusted.
- Review the design complexity findings separately. Keep the blocking
  architecture gate unchanged.
- Enable a high-severity multi-engine finding gate only after a clean
  completed audit is demonstrated. Medium and low findings remain visible;
  a high-threshold PASS is not a zero-finding audit.

No findings are suppressed or accepted by an automated exception policy.
This document is an engineering review, not independent security
certification. Real Docker lifecycle and isolation evidence remain pending.
