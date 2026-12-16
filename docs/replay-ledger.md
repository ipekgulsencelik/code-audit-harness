# Phase 3.4B.4C — persistent replay ledger prototype

This branch is stacked on PR #51 pending its security review. The ledger is connected to the signed approval verifier through an explicit
trusted-call orchestration adapter, but not to the CLI or runtime.

The claim key is the SHA-256 digest of the exact approved manifest bytes,
independent of signer identity. One manifest can be claimed at most once
within the same protected database. Future legitimate repeated executions
require independently approved distinct run identities, not deletion of
old claims.

A trusted deployment must prepare an absolute, private local directory and
call provision_ledger once to create a fresh database with this schema:

    CREATE TABLE manifest_claims (digest TEXT NOT NULL PRIMARY KEY);

The adapter opens an existing database in read-write mode, sets synchronous
FULL and uses one parameterized insert with a unique conflict target.
A committed insert is required for success. Duplicate, missing, corrupt,
locked or invalid databases deny the claim. A failed or ambiguous commit
must not authorize execution; claims may be consumed even on failure.
No automatic retry or claim release is allowed.

This is not a complete anti-replay system. Trusted ancestry and deployment
provisioning, rollback/restore protection, cross-host coordination and
authenticated run IDs remain future prerequisites.
A malicious host or replacement database is outside this adapter's trust
model. The SQLite lock timeout is not a wall-clock execution bound.
No claim grants runtime or quality gate authorization.

Eight regression tests exercise real database persistence, simultaneous
claims, invalid inputs, corruption, missing constraints and write locks.
Fresh CI and security review are required.

## Signed approval claim integration

CI run 49799725534 verified the initial eight ledger tests, with 506 tests
passing without skips on Python 3.11–3.13 and nine successful push jobs.
The new assess_and_claim adapter validates the signed approval and bundle
binding first. Only matching content proceeds to the ledger. Its immutable
result separates approval_matched from claim_committed. Neither outcome
changes runtime_verified, execution_authorized or quality_gate_passed.
Five new integration tests use real signatures and SQLite files. Their CI
and review are pending. A committed claim is consumed even if a future
runtime step fails. The protected database and clock are still external
prerequisites, and a replaced or rolled-back ledger can permit replay.

## Protected local database provisioning

CI run 49800369857 verified 511 tests without skips on the supported Linux
Python matrix, plus all nine push jobs. The next change adds an explicit
POSIX-only provision_ledger operation. It requires an existing owner-owned
0700 parent, an absolute path without parent traversal, exclusive file
creation with no-follow and mode 0600, and never replaces an existing file.
The claim path now checks the immediate parent and regular single-link file
ownership and exact modes, disables trusted schema, requires DELETE journal
mode and FULL synchronization, and verifies the exact schema within an
immediate transaction before insert. Seven new tests cover permissions,
nonreplacement, symlinks, hardlinks, trigger injection and WAL mode.

This is a local trusted-worker guard, not race-free path resolution or a
hostile-host defense. Ancestors, SQLite sidecars and the entire directory
must remain protected from concurrent untrusted or same-UID writers. The
checks cannot detect a correctly formatted replacement or rolled-back ledger.
Provisioning is explicit and must never be invoked automatically on loss or
corruption of an established database. No execution authority is introduced.
Fresh CI and security review are required for these changes.

## Independent replay authority boundary

CI run 49801687306 passed 518 tests without skips on Python 3.11–3.13 and
all nine push jobs. The next increment defines the domain ReplayAuthority
protocol and an explicit assess_authoritative_claim adapter. It requires
successful signed approval and bundle matching before asking the authority
to reserve the exact manifest digest. Only an exact True response permits
a local claim. Unavailable, ambiguous and denied responses fail closed;
local claim failure does not release the external reservation.

Six orchestration tests isolate the verifier and use two separate SQLite
files as a test-only model, including local ledger replacement, lost
responses and unavailable authority. The real signed-verification path is
covered separately by the existing integration tests. Fresh CI is pending.
The production authority must atomically commit once per digest in a
shared deployment namespace and remain durable independently of any local
restore. No production service, authentication, network transport, timeout
policy, protected provisioning or independent backup/restore policy exists
yet. Rolling back both stores can still permit replay. The older local-only
adapter remains available for tests and is not suitable for runtime
admission. No runtime or quality gate authority is granted by either path.

## PostgreSQL reservation adapter

CI run 49803156492 passed 524 tests without skips on Python 3.11–3.13.
The initial OOM fixture returned exit 137 without verified OOM termination;
run 49803156270 succeeded on rerun without weakening the security gate.

PostgresReplayAuthority takes a trusted connection factory and uses a fixed,
schema-qualified parameterized INSERT with ON CONFLICT DO NOTHING RETURNING.
It requires autocommit off, sets transaction-local synchronous_commit on,
statement_timeout 3000ms and lock_timeout 1000ms, and acknowledges only a
matching returned digest after commit and successful close. Duplicate or
unexpected responses are denied. Failures and ambiguous commits deny without
retry or release. A migration creates a digest primary key and grants the
pre-existing worker role only schema usage, INSERT and SELECT on the digest.

The dedicated trusted owner must not be the worker. Deployment must verify
that role memberships, inherited grants and default privileges cannot give
workers modification, deletion, truncation or DDL capabilities. The database
must use durable storage, fsync, independently protected backups and a
failover policy that cannot discard acknowledged reservations. Local sync
commit alone does not prove safe failover. A trusted driver factory must
configure authenticated TLS (verify-full), certificate trust, connection and
network bounds and a fresh transaction on the intended primary. SQL statement
and lock timeouts are not end-to-end deadlines. Never accept a target-supplied
DSN. No concrete driver, credentials, live service or production deployment
is introduced. Ten driver-contract tests use mocks; actual PostgreSQL
concurrency, permissions, recovery and connectivity require integration tests.
Fresh CI and security review remain pending; no execution authorization.

## PostgreSQL driver integration candidate

CI run 49804480521 verified 534 tests on each of Python 3.11–3.13;
all seven push workflows succeeded. The optional driver profile now pins
psycopg and psycopg-binary 3.3.10 as candidate roots. Its candidate workflow
resolves and independently installs wheel hashes for each supported Python
version. Candidate artifacts are not approved locks until reviewed and
committed. The base package remains dependency-free. Binary wheels bundle
native libraries; Python advisory scanning is not sufficient for their
native component inventory and vulnerability assessment.

The new trusted connection factory accepts structured configuration instead
of arbitrary DSNs, requires an absolute CA path and explicit credentials,
uses verify-full, disables GSS encryption, requires channel binding and a
read-write session, disables autocommit and sets a five-second connect
timeout. The worker's environment, certificate files and secret injection
must be controlled by deployment. The timeout is not a global deadline.
Eight mocked tests cover the connection contract and malformed inputs.
Fresh CI, real PostgreSQL TLS and concurrency tests, driver lock adoption,
permission verification, durable failover and security review are pending.
No execution authorization is granted.

## Live PostgreSQL verification fixture

CI run 49805991730 passed 542 tests without skips on Python 3.11–3.13;
all nine push jobs succeeded. Driver locks from candidate run 49805667771
are committed and Python advisory checks found no known vulnerabilities.
The new mandatory live test step uses the runner's installed PostgreSQL
binaries to initialize a disposable unprivileged cluster. It listens on
loopback only, uses ephemeral test credentials, a freshly generated CA and
server certificate, SCRAM authentication, and distinct owner and worker
roles. The test worker has only the migration's reservation permissions.
Seven live tests check negotiated TLS, rejected hostname, rejected CA,
rejected password, duplicate reservation, concurrent single winner, and
rejection of worker mutations/DDL. The fixture is stopped and removed at
exit; failure to clean up denies CI. No production credentials or target
code are used. The live suite runs separately from normal unit discovery.
Its CI results are pending. Runner PostgreSQL and OpenSSL binaries are not
independently version-pinned by this fixture. Native driver dependency
inventory, durability across independent failover, protected provisioning
and production deployment remain unverified. No execution authority is granted.

## Single-node crash recovery evidence

CI run 49806736724 passed 542 unit/regression tests and seven live PostgreSQL
tests on each of Python 3.11–3.13, with all seven push workflows successful.
The fixture now additionally executes three named tests in distinct phases:
reserve a digest while fsync and synchronous_commit are on; stop only the
disposable cluster with pg_ctl immediate shutdown and verify outage denial;
restart the same data directory and verify the committed row, duplicate denial,
and a successful fresh reservation. The last control prevents an unavailable
server from masquerading as successful replay protection. Each phase must pass.

This is a single-node crash recovery test, not high-availability failover,
power-loss testing, or a backup rollback defense. An acknowledged reservation
can still be lost if the independent authority storage is restored or an
asynchronous replica is promoted. Safe production operation needs an explicit
replication, fencing, and recovery policy. The new three tests await CI and
security review. No runtime authorization has been introduced.

## Controlled synchronous standby promotion

CI run 49808044882 passed 542 regression tests, seven live tests and three
named crash-recovery tests on each supported Python version (552 total),
with all nine push jobs successful. The next fixture increment creates a
second PostgreSQL instance from a streaming base backup, explicitly waits
for a named synchronous standby and verifies WAL flush through the acknowledged
reservation. The old fixture primary is stopped before standby promotion.
Four new live tests check read-only standby rejection, primary reservation,
stopped-primary denial, and persisted reservation plus fresh-reservation
positive control on the promoted instance. Fresh CI is pending.

Both data directories and instances share one disposable runner and use a
private Unix socket for test replication. This is controlled promotion, not
production HA, independent failure-domain replication, network partition
handling, automatic fencing or zero-data-loss failover. The promoted instance
is deliberately tested without another synchronous replica; production
admission must instead remain disabled until required redundancy is restored.
A canceled synchronous commit wait can leave a locally committed transaction
without the intended remote durability; a production adapter must explicitly
handle ambiguous acknowledgements and prove its configured replication policy.
No production deployment or runtime authorization is introduced.
