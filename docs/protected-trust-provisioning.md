# Protected trust provisioning — phase 3.4B.5

Status: initial implementation on a branch stacked on PR #52. No runtime
authorization is introduced.

The loader accepts a single versioned UTF-8 JSON snapshot with exactly
schema_version (integer 1), signers and approvals. Both lists contain
1–1024 entries. Signers contain signer_id, public_key_hex (32-byte key
encoded as lowercase hex), not_before, expires_at and revoked. Approvals
contain digest, not_before, expires_at and revoked. Existing domain registry
validation enforces unique identifiers, public keys and approval digests,
validity intervals and exact types. Duplicate fields, unknown fields,
unsupported versions, malformed encodings and oversized inputs are denied.

The expected SHA-256 digest must be obtained independently from a trusted
deployment control plane; it must not be calculated from the received
snapshot for use as its own trust anchor. The loader verifies the exact
bytes before parsing. The combined snapshot binds both registries to the
same independently pinned version and never returns partial data.

The POSIX file loader requires an absolute path without parent traversal,
an owner-private immediate directory (0700), and a regular owner-only file
(0400 or 0600) with a single hard link. It opens without following the
final symlink and uses nonblocking open plus descriptor metadata checks
before bounded reading (512 KiB maximum). Errors raise ValueError; there
is no fallback registry. All directory ancestors and same-UID processes
must be protected independently. This is not a race-free hostile-host
filesystem guarantee. Windows file loading is deliberately unsupported.

## Deployment prerequisites

The current independently trusted digest must survive rollback and restore,
and be updated atomically with an operator-approved trust rotation. A stale
digest paired with a stale snapshot is still accepted by this parser.
Trust anchor distribution, monotonic versioning, revocation freshness,
authenticated time, protected identity and operator provisioning are not
implemented. Revocation must not be inferred solely from file permissions.
No candidate-supplied registry, clock or digest may authorize execution.

Seventeen new tests cover exact-byte pinning, malformed schemas, duplicates,
revocation, private file access, missing files, permissions and link/FIFO
rejection. CI and security review are pending. The parent branch passed
556 tests per supported Python version and 18/18 push/PR jobs.
