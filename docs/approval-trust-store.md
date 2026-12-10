# Phase 3.4B.4a — approval trust registry

The immutable registry contains up to 1024 unique SHA-256 manifest pins.
Each entry has a half-open UTC Unix-second validity interval and a revocation
flag. The registered-approval adapter checks membership and validity before
reusing the existing exact manifest and bundle matching checks.

The registry and clock must be supplied independently of the audited target.
No registry loader, protected distribution, signature verification, signer
authentication, durable replay ledger, or execution authorization is provided.
Revocation reflects only the supplied snapshot; stale snapshots are not
detected. This deliberately adds no dependencies and does not change the CLI
or runtime composition. All execution authorization flags remain false.

Nine regression tests cover the new boundary. CI must pass before merge.
