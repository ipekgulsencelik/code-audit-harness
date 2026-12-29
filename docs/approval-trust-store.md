# Phase 3.4B.4a — approval trust registry

The immutable registry contains up to 1024 unique SHA-256 manifest pins.
Each entry has a half-open UTC Unix-second validity interval and a revocation
flag. The registered-approval adapter checks membership and validity before
reusing the existing exact manifest and bundle matching checks.

The registry and clock must be supplied independently of the audited target.
The phase 3.4B.4a contract alone had no registry loader. It provides no
protected distribution, signature verification, signer authentication,
durable replay ledger, or execution authorization.
Revocation reflects only the supplied snapshot; stale snapshots are not
detected. This deliberately adds no dependencies and does not change the CLI
or runtime composition. All execution authorization flags remain false.

Nine regression tests cover the new boundary. CI must pass before merge.

## Phase 3.4B.4b — pinned registry loading

Trusted deployment code may now load a registry snapshot with an independently
obtained SHA-256 pin via `load_pinned_registry(raw, trusted_digest=...)` in
`codeaudit.infrastructure.approval_registry`. The caller provides the raw
bytes and the protected expected digest; the harness does not open paths,
discover pins, fetch registries, or compute the expected pin for the caller.

The version-1 ASCII JSON document has exactly two top-level fields:
`schema_version` (the integer 1) and `pins` (a nonempty array of at most
1024 entries). Every entry has exactly `digest` (canonical
`sha256:<64 lowercase hex digits>` of the approved manifest), `not_before`
and `expires_at` (integer UTC Unix seconds), and an explicit Boolean
`revoked` field. The registry itself is independently pinned using the same
canonical digest representation.

The 256 KiB input cap and exact-byte digest check apply before JSON decoding.
Duplicate fields (including escaped aliases), unknown or missing fields,
duplicate pins, invalid intervals and non-integer numeric values are
rejected. No partial registry is returned. A valid result is the immutable
trust store consumed by `assess_registered_approval`, which still checks the
active manifest pin and exact candidate and bundle identities.

A pinned snapshot provides integrity against a protected external digest,
not signer identity, protected distribution, freshness, rollback prevention
or replay resistance. The operator must distribute a current registry pin
and trusted clock separately; a stale but still pinned snapshot cannot
detect a subsequent revocation. No execution adapter, execution authorization,
runtime verification, quality gate authority or CLI flag is introduced.
