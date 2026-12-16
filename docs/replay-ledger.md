# Phase 3.4B.4C — persistent replay ledger prototype

This branch is stacked on PR #51 pending its security review. The ledger is
not connected to the approval verifier, CLI, or runtime.

The claim key is the SHA-256 digest of the exact approved manifest bytes,
independent of signer identity. One manifest can be claimed at most once
within the same protected database. Future legitimate repeated executions
require independently approved distinct run identities, not deletion of
old claims.

A trusted deployment must pre-create an absolute, protected local database
with this schema:

    CREATE TABLE manifest_claims (digest TEXT NOT NULL PRIMARY KEY);

The adapter opens an existing database in read-write mode, sets synchronous
FULL and uses one parameterized insert with a unique conflict target.
A committed insert is required for success. Duplicate, missing, corrupt,
locked or invalid databases deny the claim. A failed or ambiguous commit
must not authorize execution; claims may be consumed even on failure.
No automatic retry or claim release is allowed.

This is not a complete anti-replay system. Trusted database provisioning,
schema verification, filesystem permissions, rollback/restore protection,
cross-host coordination, authenticated run IDs and integration after
signature and approval verification remain future prerequisites.
A malicious host or replacement database is outside this adapter's trust
model. The SQLite lock timeout is not a wall-clock execution bound.
No claim grants runtime or quality gate authorization.

Eight regression tests exercise real database persistence, simultaneous
claims, invalid inputs, corruption, missing constraints and write locks.
Fresh CI and security review are required.
