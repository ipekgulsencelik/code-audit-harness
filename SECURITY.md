# Security policy

## Reporting a vulnerability

Please report security problems in CodeAudit Harness privately, through
GitHub's private vulnerability reporting:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Describe the issue, the affected version or commit, and the steps to
   reproduce it.

Do not open a public issue, pull request or discussion for a vulnerability
before it is fixed.

## What counts as a vulnerability

The harness is a review gate, not a sandbox. Read the
[security model](docs/security-model.md) for what it guarantees. Examples of
reports in scope:

- A way for audited code to be imported, executed or to load its own
  configuration or plugins.
- A way to turn a run that should be FAIL or INCOMPLETE into PASS (for
  example, hiding files, findings or tool failures).
- Report output that leaks source lines, credential values or raw tool
  messages, or that injects control sequences.
- Escaping the documented input bounds, symlink handling or Git hardening.

Out of scope, unless they break a guarantee above:

- Missed detections and false positives of the heuristic rules. These are
  documented as known blind spots in the [rule catalog](docs/rules.md);
  please open a normal issue to suggest an improvement.
- Problems that need a malicious `.git` directory, harness installation,
  verification tool or graph policy, which are trusted by design.

## Supported versions

The project is in alpha. Only the latest release (currently `0.2.x`) and
`main` receive security fixes.
