# Phase 3.4B.4c — single-host approval claim ledger

The registry's content-matching assessment remains non-consuming and
non-authorizing. Trusted deployment code may explicitly provision a
`SQLiteReplayLedger` at an absolute path in an existing owner-private
Linux directory, outside the audited target and inaccessible to its users.
Call `initialize()` only during deliberate first-time provisioning. It
never overwrites existing files. A claim never creates a missing database,
repairs a corrupt database, or silently substitutes another ledger.
Provisioning errors require operator investigation.

Use the trusted `claim_registered_approval(..., ledger=ledger)` adapter
after supplying the independently maintained registry, clock, candidate and
bundles. It first repeats the full existing approval match (active,
non-revoked pin, exact manifest and candidate identities, and actual bundle
digests). An unmatched approval never reaches the ledger. The key is the
canonical SHA-256 of the exact approved manifest bytes, not the path,
candidate identifier or registry snapshot. A transaction with an exclusive
primary-key identity and serialized writers records the first claim;
subsequent attempts for that digest return `already-claimed`, including
after reopening the ledger. A separately pinned manifest with different
bytes is a separate approval, not a semantic duplicate.

Claims require the existing owner-private single-link regular file, expected
database application ID, version, exact schema and rollback journal mode.
SQLite EXTRA synchronization is required and checked on each connection.
This also syncs the journal directory after deletion. The lock wait is bounded to one
second per SQLite busy operation. Failure, missing data or an invalid
adapter response yields `ledger-unavailable`; a failed or uncertain
commit must not be treated as an available approval. Recorded claims are
not refunded after downstream failure, and there is no reset or pruning API.
Results are bookkeeping only: execution, runtime and gate authority remain
false even for `recorded`.

The ledger relies on a trusted single host, local filesystem and operator
protection of the directory and its ancestors, including any SQLite sidecar
files. It cannot detect privileged modification, deletion/recreation,
restoring an older database, filesystem rollback, a forked database, stale
registry snapshots, or concurrent hostile path replacement. It is not a
distributed or tamper-proof ledger. The trusted supplied time is the
approval-evaluation timestamp, not an attestation of current time at a later
runtime handoff. No dynamic execution adapter, CLI integration, automatic
retries or actual target execution is introduced.
