# Production replay authority admission policy (proposed, not implemented)

Status: release blocker for any runtime authorization. No currently exposed
adapter establishes production admission. The single-node and two-instance
fixtures are test evidence, not independent-failure-domain certification.

## Required invariants

- One independently provisioned authority namespace across all workers.
  Restore, recreation, reconfiguration or namespace changes must not permit
  a previously consumed manifest to become available again.
- Worker credentials grant only reservation INSERT and digest SELECT.
  Owners, replication identities and failover controllers are separate.
- TLS server identity and channel binding are verified; credential and CA
  rotation is controlled by the deployment rather than audited repositories.
- The current primary has a trusted, exclusive writer epoch. External
  fencing prevents an old primary from accepting writes before promotion.
  DNS changes, connection failure and pg_is_in_recovery alone are not fencing.
- The authority requires durable WAL on the primary and designated standby
  in separate failure domains. No automatic asynchronous downgrade.
- A successful local commit is not sufficient proof of remote durability.
  Cancellation, timeout, lost response or uncertain replication evidence
  denies admission. A reservation may remain consumed.

## Admission and transition rules

| State | New reservations for runtime admission |
| --- | --- |
| Unknown or unverified deployment | Deny |
| Healthy, fenced primary and verified redundant durability | Eligible for additional approval checks only |
| Standby absent, stale, unknown or replication degraded | Deny |
| Primary ownership uncertain or partition detected | Deny |
| Promotion or restore in progress | Deny |
| Promoted primary without restored redundancy | Deny |
| Ambiguous commit, storage rollback, or continuity uncertain | Deny; quarantine namespace |

Health observations are advisory, not an atomic commit guarantee.
A future implementation must bind the reservation, active writer epoch and
durability evidence. It must fail closed if the evidence is missing or
inconsistent. Merely querying pg_stat_replication before INSERT is inadequate
because topology may change between check and commit.

## Recovery and failover runbook requirements

1. Disable admission across all workers through a trusted control plane.
2. Establish exclusive fencing of the old primary; an unreachable host alone
   is not evidence. Do not promote if fencing cannot be demonstrated.
3. Verify candidate timeline, WAL durability and continuity against an
   independently protected record of acknowledged reservations. Do not infer
   continuity just from a responsive SQL server.
4. Promote the approved candidate and provision independent redundancy;
   verify the required synchronous policy and distinct failure domains.
5. Reconcile uncertain reservations as consumed, not reusable. If continuity
   cannot be proven, quarantine the authority namespace; do not silently
   replace it with a fresh empty database.
6. Obtain independent review of recovery evidence before re-enabling admission.
   A recovery operator cannot override signed approval and bundle checks.

## Release acceptance evidence

- Network partition and stale primary tests with enforced fencing.
- Replica disconnect before, during and after commit; no positive admission
  on ambiguous commit or degraded redundancy.
- Acknowledged reservation survives promotion on independent hosts; duplicate
  remains denied, while a distinct approved manifest is accepted.
- Backup restoration with intentionally missing claims quarantines namespace.
- Credential/CA rotation and role inheritance checks; no delete/update/DDL.
- Bounded network calls and resource limits; no retry after ambiguous commit.
- Reviewed deployment, independently protected continuity evidence and
  operator runbook; native library and platform vulnerability inventory.

The current PostgreSQL adapter uses synchronous_commit=on but does not prove
this policy, enforce external fencing, or bind a trusted durability receipt.
It must not be wired to runtime authority until these prerequisites are
implemented and verified.

References:
- https://www.postgresql.org/docs/current/runtime-config-replication.html
- https://www.postgresql.org/docs/current/warm-standby.html


## Phase 3.4B.6F.1 — recovery evidence contract

The preceding composed fixture and credential-name correction (d375da4)
passed all seven push and seven PR workflows. The first HA increment
introduces immutable writer topology and recovery report records plus a pure
consistency assessor. It requires the same independently provisioned replay
namespace, exact next writer epoch, increasing PostgreSQL timeline, promotion
of the designated standby, and a replacement standby distinct from the old
primary. Reintroducing the old primary is intentionally outside this initial
conservative policy.

Controller and witness reports must agree with one another and the separately
trusted previous/proposed epochs and continuity checkpoint digest. Every
reported control must be explicitly true: admission disabled, old primary
fenced, all claims reconciled, ambiguous claims consumed, redundancy restored,
and independent failure domains. Nine regression tests cover matching evidence,
missing or disagreeing reports, invalid transitions, checkpoint mismatch,
malformed data and missing controls. Fresh CI is pending.

This checks consistency of supplied records only. A digest is not proof of
claim continuity; booleans are not fencing mechanisms; a higher timeline
does not prove WAL ancestry. The assessor cannot authenticate reports,
establish independence, prove current topology or authorize any action.
The result has promotion_authorized, admission_authorized and
execution_authorized permanently false. No adapter or runtime path consumes
this assessment. External fencing, protected epoch and checkpoint persistence,
authenticated observations, WAL ancestry and durability verification,
partition/restore tests, and binding the reservation to the active writer
epoch remain release blockers.


## Phase 3.4B.6F.2A — persistent writer metadata candidate

The clock correction 208c58b passed seven push and seven PR workflows;
Codex reported no major issues on that head. This increment adds a
WriterEpochRecord binding topology to a checkpoint digest and a separate
PostgreSQL schema with append-only history. The reader is bound to an
independently provisioned namespace. A restricted publisher function
compares the full current predecessor, requires the exact next epoch and
an increasing timeline, and uses a unique namespace/epoch key to arbitrate
concurrent successors. The publisher has no direct table write grants.
Exact receipt plus confirmed commit are required; uncertain results deny
success and are never automatically retried. Bootstrap is explicit.

Ten mocked driver tests cover receipt binding, invalid transitions,
namespace mismatch, malformed data, unavailable service and ambiguous
commit. The migration is not yet exercised by live PostgreSQL tests; fresh
CI and separate database concurrency/privilege testing remain necessary.
The namespace pin is an adapter configuration guard, not a database role
restriction: a trusted publisher with access to this function can advance
any already bootstrapped namespace in its database. Use a dedicated
database and independently protected role/connection per deployment.
The owner and publisher remain trusted. No fencing, authenticated recovery
report, WAL continuity proof, independent rollback protection or runtime
admission is implemented. No existing reservation path is connected to
this metadata.


## Phase 3.4B.6F.2B — live writer metadata fixture

Head 382dfff passed all seven push and seven PR workflows and Codex
reported no major issues. The mandatory disposable PostgreSQL runner now
provisions the writer schema in a dedicated database on the separately
initialized witness cluster, with distinct credentials and explicit
bootstrap. Four named live cases check role restrictions, exact
predecessor matching, concurrent competing successors (one winner),
stale predecessor denial, unavailability and recovery of committed
epoch/checkpoint metadata after an immediate database stop. The fixture
runs each crash stage in a separate Python process. Fresh CI pending.

The node names and timelines in these records are synthetic. This is a
metadata persistence test, not a real primary promotion or independent
failure-domain certification. The witness cluster shares the disposable
runner and test CA. Physical fencing, authenticated recovery evidence,
WAL ancestry and durability receipts, protection against restored stale
backups, and binding reservations to writer epochs remain outstanding.


## Phase 3.4B.6F.3A — authenticated recovery report candidate

The F.2B live fixture head 46e9275 passed all seven push and seven PR
workflows. This increment introduces a versioned, domain-separated Ed25519
protocol for two independently pinned recovery signers. Each assessment
generates a new random 32-byte challenge. The canonical signed payload binds
the signer role, old checkpoint, full previous/proposed topology, proposed
checkpoint, all recovery controls and a validity interval of at most 60
seconds. Both signatures and the entire final trusted-time uncertainty
window must verify before the existing evidence-only assessor is called.
No cached report, fallback or automatic retry is used. Twelve real-signature
regression tests cover the positive path, replay, role/key substitution,
tampering, checkpoint binding, expiry, missing time and unavailable exchange.
Fresh CI pending.

This protocol does not establish that a reported fence was physically
enforced. The signer keys and exchange adapters must be independently
provisioned; distinct bytes are not proof of independent ownership.
The exchanges are typed in-process ports, not a network protocol or a
bounded transport implementation. The trusted deployment must enforce
deadlines, authenticate and guard time, protect key lifecycle, and require
signers to collect actual observations after challenge receipt. No
production key provisioning, transport, persistent freshness, WAL ancestry
or writer-epoch binding of reservations is implemented. No authorization
flag is enabled.


## Phase 3.4B.6F.3B — bounded TLS recovery transport candidate

Head 3bc4f04 passed all seven push and seven PR workflows after a rerun of
the Python 3.12 PR job; the first attempt failed restarting the disposable
witness server. Its root cause is not established. Codex reported no major
issues for that head.

The existing direct TLS 1.3 challenge transport is reused with a bounded
response size, preserving the 112-byte time protocol. Recovery uses a
2048-byte frame: four-byte big-endian JSON length, canonical ASCII report
payload, detached 64-byte Ed25519 signature and zero padding. Decode
requires exact frame size and canonical round-trip, rejecting duplicate or
extra fields, malformed types and invalid padding. The shared transport
uses a single 1.5-second deadline per endpoint, verified hostname and
independently configured CA, numeric IPv4 address, no DNS/redirect/proxy or
plaintext fallback. Nine new tests cover framing, malformed data and
mocked fragmented/timeout/truncated TLS exchanges. Fresh CI pending.

The transport authenticates the TLS endpoint, not the report contents:
the signed recovery verifier remains mandatory. The endpoint serves one
report per connection; bytes beyond the fixed frame are not consumed or
interpreted. No network server, live recovery TLS integration, production
key lifecycle, external fencing, physical independence or runtime
authorization is established. The existing live time TLS fixture remains
mandatory. The next increment should exercise both recovery endpoints
with real TLS and signatures before advancing to WAL durability.


## Phase 3.4B.6F.3C — live recovery TLS fixture

Head 814e580 passed all seven push and seven PR workflows and Codex
reported no major issues. The mandatory disposable runner now exercises
seven live recovery TLS cases alongside the existing time protocol.
Two loopback listeners use real TLS 1.3, separate Ed25519 signing keys,
fresh verifier challenges and bounded frame decoding. Tests cover
matching signed reports with all authorization flags false, stale
challenge rejection, wrong signing key despite valid TLS, expired
reports, wrong CA, wrong hostname and truncated frame. Fresh CI pending.

The listeners intentionally share the disposable certificate/CA, process
and runner; time and physical topology are synthetic. This demonstrates
protocol composition, not independent production signers or enforcement
of external fencing. Production signer deployment, independent keys and
certificate lifecycle, actual fence evidence, WAL ancestry and durability,
and binding reservations to the active writer epoch remain outstanding.


## Phase 3.4B.6F.4A — WAL continuity evidence contract

Head 25777fe passed all seven push and seven PR workflows and Codex
reported no major issues. The first WAL increment models bounded PostgreSQL
system identifiers, timeline identifiers and WAL positions, with versioned
checkpoint digests bound to the exact writer epoch records. A pure assessor
requires a reported direct parent/child fork, candidate replay at the fork,
no loss of the protected predecessor checkpoint, and reported primary and
designated standby flush positions at or above the proposed checkpoint.
For this initial quiesced transition the reconciled claim inventory digest
must remain exactly unchanged; newly discovered uncertain claims require
reconciliation before assessment. Twelve unit tests exercise the positive
path, wrong cluster/lineage, replay and flush gaps, checkpoint substitution,
inventory mismatch and malformed coordinates. Fresh CI pending.

These are consistency checks of synthetic or externally supplied records.
Neither LSN comparison nor matching digests establishes WAL ancestry,
durability, inventory completeness or authenticated observations. The
caller must independently protect checkpoint records, collect verified
timeline history and inventory evidence and ensure admission is quiesced.
The assessor is not wired to the signed recovery flow, SQL reservation,
promotion or execution. All authorization flags remain false. Live
PostgreSQL collection and validation, independently protected inventory,
actual fencing and epoch-bound atomic reservation remain release blockers.


## Phase 3.4B.6F.4B — local PostgreSQL WAL observation candidate

Head e0a9f7b passed all seven push and seven PR workflows and Codex
reported no major issues. This increment adds a dedicated read-only WAL
reader and separate TLS monitor connection factory, without relaxing the
existing read-write reservation connection policy. A primary sample reads
its system identifier, control checkpoint timeline and local flush LSN.
A streaming standby sample reads its own system identifier, control
checkpoint timeline, WAL receiver timeline and flushed LSN, and replay
LSN. The receiver timeline is not the replay timeline. The reader requires
the configured system identifier and expected recovery role, rejects
missing coordinates and closes/rolls back without committing. Ten mocked
tests cover parsing, role/cluster mismatch, missing data, errors, and
monitor connection security policy. Fresh CI pending.

These queries are advisory, not atomic or authenticated WAL lineage
proofs. The checkpoint timeline can lag the current timeline. Receiver
statistics do not establish sender identity, replay ancestry or remote
durability of an individual commit. Monitoring credentials must be
separately provisioned with the minimum necessary access to the control
functions and receiver statistics; no production grants are applied.
Network deadlines and protected endpoint configuration remain external.
The next increment must exercise actual primary and standby queries,
role privileges and recovery with the disposable PostgreSQL fixture.
No reader is wired into admission, promotion or reservation.

PostgreSQL reference:
- https://www.postgresql.org/docs/18/functions-info.html
- https://www.postgresql.org/docs/18/monitoring-stats.html


## Phase 3.4B.6F.4C — live WAL monitoring across fixture promotion

Head fa13bae passed all seven push and seven PR workflows and Codex
reported no major issues. The mandatory physical replication fixture
provisions a separate monitoring login with CONNECT, explicit control
function execution and pg_read_all_stats (a broad statistics privilege,
not a production least-privilege certification). The role and grants
are replicated before promotion. Four named live tests exercise the
primary and streaming standby samples against a fixed independently
captured system identifier, parent timeline and flush floor; role and
cluster mismatch; denied direct claim mutations; old-primary outage;
and changed role/timeline after controlled promotion and CHECKPOINT.
The runner waits for replay through the fixed flush floor before
sampling. Existing replay survival and duplicate denial tests remain
mandatory. Fresh CI pending.

This tests actual queries on two local data directories, not the full
WalRecoveryObservation assessor, authenticated timeline history, a
complete reconciled inventory, lost-claim restoration, restored
redundancy or physical independent fencing. The stop/promotion is
performed by the isolated fixture only. No production grants or
runtime authorization are added.

## Phase 3.4B.6F.4D — independently pinned timeline history candidate

Head 8a63460 passed seven push and seven PR workflows; Codex reported no
major issues. This increment adds a bounded, dependency-free parser for
ASCII PostgreSQL timeline history, a versioned digest binding exact
history bytes to the child timeline, and a direct-parent/fork comparison
against an independently supplied pin. It rejects oversized, malformed,
nonmonotonic or substituted history and indirect ancestor claims.
Ten synthetic unit tests cover matching, tampering, lineage and bounds.
Fresh CI pending.

This deliberately conservative parser accepts a subset of history file
format (ASCII, LF, bounded records and positions). It does not fetch live
history, establish the origin of the pin or verify actual WAL contents,
durability, inventory completeness or physical fencing. It is not wired
into admission, promotion or execution; no authorization is introduced.

## Phase 3.4B.6F.4E — local live timeline history collection

Head bea27a3 passed seven push and seven PR workflows and Codex reported
no major issues. A Linux-only collector uses a caller-owned trusted
directory descriptor, fixed child-timeline filename, no-follow/nonblocking
read-only open, regular-file/owner/link/device/permission/size checks,
bounded reads and stable metadata checks including the final named entry.
Ten unit tests cover read success and rejection of unsafe or changing
entries. A mandatory disposable PostgreSQL fixture test reads the real
promoted history and compares its digest, parent and fork with a separate
shell reference and the acknowledged WAL floor. Fresh CI pending.

The fixture reference reads the same file on the same runner and is not
independent authentication. The collector assumes trusted descriptor
provenance, protected mount and same-UID writers, and local filesystem
semantics. It does not protect against a malicious host or establish
independent pin provisioning, WAL ancestry of actual segments, durability
or fencing. No production filesystem grants, admission, promotion or
execution integration are added.

## Phase 3.4B.6F.4F — dual signed WAL evidence candidate

Head 4ffa9e8 passed all fourteen workflows and Codex reported no major
issues. This increment requires two distinct pinned Ed25519 keys, a fresh
32-byte challenge, role-separated canonical reports covering complete WAL
observations, exact history digests and bounded validity. Both reports
must agree, match the independently provided checkpoint records and
existing WAL consistency policy, match the locally collected history
bytes and direct fork, and remain valid across the final trusted time
window. Eleven synthetic real-signature tests cover success, tampering,
disagreement, replay, time, checkpoint and durability gaps. Fresh CI pending.

This is a typed exchange candidate, not a deployed independent signer
service or network transport. Actual independent observations, signer
key lifecycle, guarded time and bounded exchanges remain deployment
requirements. No proof of physical fencing, actual WAL durability or
authorization is added. No reservation, promotion or runtime wiring.


## Stabilization — optional Ed25519 test discovery

Synchronized head b30c00d passed all fifteen workflows after an initial
OOM probe returned INCOMPLETE (exit 137 without positive OOMKilled evidence).
The failed workflow succeeded on rerun; root cause remains unconfirmed.
No OOM criteria were relaxed. Codex found a P2 regression in optional
cryptography test discovery. Recovery and WAL signature tests now skip
when the optional backend is absent, with postponed annotations, and
raise on missing imports when CODEAUDIT_REQUIRE_ED25519=1. CI exercises
signature test discovery before backend installation and checks mandatory
missing-backend denial in both affected modules. The existing installed
backend full suite and live fixture remain mandatory. Fresh CI pending.
No authorization or merge change.


## Phase 3.4B.6F.5A — split-brain writer-view evidence screen

Head 91c0836 passed all fifteen workflows and Codex reported no major
issues; the optional backend P2 thread is resolved. The initial
split-brain increment defines bounded writer views from controller and
witness, with exact current authority record and endpoint identities,
one reported primary and one reported standby, consistent cluster and
checkpoint/receiver timeline, and flush/replay at or above the pinned
checkpoint. Both views must be valid throughout the final trusted time
window; validity is capped at ten seconds. Missing or conflicting views
deny evidence matching; differing WAL positions above the floor need not
be equal. Fourteen synthetic tests cover role conflicts, stale epochs,
unavailable reports, endpoint substitution, cluster/timeline mismatches,
durability gaps and time uncertainty. Fresh CI pending.

The screen assumes independently protected expected current records,
authenticated endpoint mapping, fresh independent observations and guarded
time. It does not authenticate the views, guarantee freshness or
linearizability of the authority itself, exclude unobserved writers,
perform physical fencing, enforce synchronous replication, or make a
reservation atomic with the active writer epoch. Matching views still
leave all authorization flags false. Next increments must bind reports
to fresh challenges and actual authorities, implement external fencing
and atomic enforcement, and test genuine partition/failover scenarios.


## Phase 3.4B.6F.5B — authenticated writer views

Head 52cb9c5 passed all fifteen workflows; the Python 3.12 PR job ran
827 tests and the quality gate passed. Codex reported no major issues.
The next increment uses distinct pinned Ed25519 keys and callbacks,
a fresh 32-byte challenge per assessment, canonical role-separated
messages binding the entire writer view, and final guarded-time
evaluation through the existing evidence-only screen. The controller
signature is verified before contacting the witness. Invalid inputs,
unavailable backend, exchange failures, stale and conflicting signed
views deny matching; no fallback or retry. Fourteen synthetic tests
(two backend-independent, twelve real-signature cases) and the
pre-install mandatory-backend denial check cover the new contract.
Fresh CI pending.

The caller must independently establish current authority, endpoint
identity, key lifecycle, fresh observations and bounded transport.
Distinct pinned keys do not prove failure-domain independence.
A valid report is not proof of fencing, durability or atomic current
writer enforcement. No reservation, promotion, admission or execution
authorization is introduced. Physical fencing and genuine network
partition acceptance remain outstanding.


## Phase 3.4B.6F.5C — bounded TLS writer-view transport

Head 3a3e160 passed all fifteen workflows; the Python 3.12 PR job ran
841 tests and passed the multi-engine gate. Codex reported no major
issues. This increment adds a 2048-byte writer-view frame with a
four-byte length, canonical ASCII JSON, a detached 64-byte signature
and zero padding. Decoding reconstructs the strict domain contracts and
requires exact canonical re-encoding. The existing TLS challenge
transport supplies TLS 1.3 server identity verification with a protected
CA, numeric IPv4 endpoint, one 32-byte challenge and a shared 1.5-second
exchange deadline. Ten codec and mocked transport tests exercise valid
and maximum-size views, malformed and substituted fields, padding,
fragmentation, truncation and deadline denial. Fresh CI pending.

This adapter reads exactly one frame, not EOF or the absence of trailing
wire bytes. It does not independently verify signatures; use it with the
existing SignedWriterViewVerifier. Actual TLS signer integration,
client authentication policy, independent endpoint and key provisioning,
live independent observations, genuine partitions, physical fencing and
atomic writer enforcement remain outstanding. No admission, promotion,
reservation or execution authorization is introduced.


## Phase 3.4B.6F.5D.1 — live TLS writer-view fault integration

Head c1b570f passed all fifteen workflows; the Python 3.12 PR job ran
851 regression tests and passed the multi-engine gate. Codex reported
no major issues. The next increment composes the signed writer verifier
and fixed-frame TLS transport using real ephemeral loopback TCP/TLS
listeners and distinct Ed25519 signer keys. Twelve mandatory fixture
tests exercise positive matching without authorization, refused
controller/witness connections, disconnect, truncation, stalled
response deadline, signed conflicting primary and stale epoch, replay
across separate connections, wrong signer, expiration, and wrong
CA/hostname (two subcases). The existing disposable CI fixture runs
these tests before releasing its certificate files. Fresh CI pending.

This fixture uses one runner, one certificate/CA and process, and
synthetic time, authority and WAL values. It is evidence of transport
fault rejection, not actual independent failure domains, database
network partition, physical fencing, replica durability, real signer
deployment or atomic writer enforcement. No production authorization
or grants are added. Actual partition/fencing acceptance is outstanding.


### Phase 3.4B.6F.5D.1 — deadline regression correction

Head 633e77d passed all fifteen workflows, 851 regression tests and
twelve live TLS tests. Codex P2 identified a false-positive risk: the
stalled witness could close after its four-second fixture hold, allowing
a broken transport deadline to pass by disconnect rather than timeout.
The test now requires an actual TimeoutError, a still-held witness
before fixture expiry, and a monotonic witness exchange duration below
2.5 seconds (scheduling allowance around the unchanged 1.5-second
production deadline). Cleanup always releases the witness. A thirteenth
mandatory live test mutates the deadline to ten seconds and requires the
specific fixture-hold-expired assertion to detect the regression.
Fresh CI/review pending. No production deadline, authorization or
fencing behavior is changed.


## Phase 3.4B.6F.5D.2 — live replica disconnect and recovery

Head aa43452 passed all fifteen workflows, 851 regression tests and
13 live TLS tests, including the deadline mutation negative control.
Codex reported no major issues; the P2 thread was resolved.

The next fixture increment exercises writer-view screening using
actual PostgreSQL WAL reader samples before, during and after a
replication interruption. The disposable standby is restarted with
an empty command-line primary_conninfo override while the primary
remains reachable. The fixture verifies absent sender/receiver,
unchanged synchronous primary configuration, reachable read-only
standby and refusal of missing streaming samples. Restoring the
original startup options must restore synchronous streaming, flush
and replay through the original fixed WAL floor. Two new mandatory
test methods are invoked three times (positive, disconnect, positive).
No persistent connection configuration or runtime policy is changed.
Fresh CI pending.

This is a real replication disconnect using an administrative
fixture restart, not a packet-level partition with both processes
continuously running. The two observations share a runner; authority,
claims digest and time are synthetic. No signed live authority,
commit-in-flight interruption test, physical fence, or atomic
reservation enforcement is established. All authorization flags
remain false even after recovery. Independent production acceptance
remains outstanding.


## Phase 3.4B.6F.5D.3 — ambiguous commit during replica disconnect

Head 2fe5bfe passed all fifteen workflows and Codex reported no major
issues. The next fixture increment submits a new reservation while the
replica is already disconnected, observes the exact worker backend
waiting on SyncRep, and terminates that backend before replica
acknowledgement. The adapter must return false while the primary
retains the locally committed claim. Before promotion the fixture
requires synchronous streaming, flush and replay through the newer
WAL floor; it checks the ambiguous claim on both nodes and rejects
a duplicate on the primary. After stopping the original primary and
promoting the replica, the claim must still exist and deny duplicate
reservation. Three mandatory live tests; fresh CI pending.

This tests backend termination during a real synchronous commit wait,
not a packet drop mid-commit or arbitrary PostgreSQL cancel/timeout
semantics. It uses private fixture admin access, a single runner and
the existing legacy reservation adapter, not the production bound
writer enforcement path. False means no confirmed acknowledgement,
not rollback; no retry, new production authorization, physical fencing
or durability guarantee is introduced. Actual independent partition
and cancellation/warning acceptance remain outstanding.


## Phase 3.4B.6F.5E.1 — physical fence evidence contract

Head cff9c6d passed all fifteen workflows, 851 regression tests,
three ambiguous-commit integration tests and the multi-engine gate.
Codex reported no major issues. The next increment defines a pinned
fence plan with exact previous/proposed writer records, immutable
resource identity digest and externally unique hold identity digest.
The conservative policy requires both observers to report power off,
restart inhibited and write access revoked for the same exact hold
and transition, with validity no longer than ten seconds and the
entire guarded time window inside both reports. Twelve synthetic
regression tests cover missing evidence, conflicting identity/hold,
checkpoint substitution, incomplete controls, invalid transitions
and time. Fresh CI pending.

All three controls are deliberately required; this is a conservative
candidate policy, not a claim that every deployment must implement
the same mechanisms. The plan alone cannot prove identity, uniqueness
or freshness; these must be independently established by the caller.
Reports are not authenticated by this increment. No actual power,
storage, network or infrastructure command is issued. No provider
integration, persistent hold enforcement, release protocol, or
physical fencing proof exists yet. No authorization flags are enabled.
Actual out-of-band enforcement and independent production acceptance
remain blockers.


## Phase 3.4B.6F.5E.2 — authenticated fence observations

Head 0bd9a68 passed all fifteen workflows, 863 regression tests,
and the multi-engine gate. Codex reported no major issues.
The new verifier binds complete fence observations to a dedicated
versioned message domain, observer role and fresh 32-byte challenge.
Distinct pinned Ed25519 public keys verify controller and witness
before reading guarded time and applying the existing fence evidence
policy. Fourteen synthetic tests (twelve real-signature tests and two
backend-independent boundary tests) cover replay, substitutions,
tampering, wrong signer/role, incomplete controls, expiry, missing
backend, and unavailable observers without retry. Mandatory-backend
discovery is included in CI. Fresh CI pending.

Signers must actually collect fresh out-of-band observations after
receiving the challenge; distinct keys do not prove independent
failure domains. Trusted plan/hold provisioning, protected key
lifecycle, bounded authenticated transport and actual persistent
fence enforcement remain outstanding. No provider operation, release,
promotion, admission, reservation or execution authorization is added.


## Phase 3.4B.6F.5E.3 — bounded TLS fence evidence transport

Head de60229 passed all fifteen workflows, 877 regression tests,
and the multi-engine gate. Codex reported no major issues.
This increment adds a fixed 2048-byte fence frame containing a
four-byte length, canonical ASCII JSON observation, detached 64-byte
signature and zero padding. Decoding reconstructs strict fence plan,
writer record and observation contracts and requires exact canonical
re-encoding. The existing TLS challenge transport provides pinned
CA/hostname verification, TLS 1.3, numeric IPv4 endpoint, 32-byte
challenge and one 1.5-second exchange deadline. Eleven codec and
mocked transport tests cover maximum bounded observations, malformed
nested fields, duplicate fields, invalid controls, transition and
validity, padding, fragmentation, truncation and deadline denial.
Fresh CI pending.

Use with SignedFenceVerifier; frame parsing does not authenticate
signatures or prove physical isolation. The adapter reads one fixed
frame without requiring EOF or rejecting subsequent wire bytes.
Client authentication, real TLS signer integration, independent
resource/hold provisioning and external persistent fencing remain
outstanding. No infrastructure operation or authorization is added.


## Phase 3.4B.6F.5E.4 — live TLS fence observation integration

Head 9ff61a0 passed all fifteen workflows, 888 regression tests,
and the multi-engine gate. Codex reported no major issues.
The next increment composes SignedFenceVerifier with TlsFenceTransport
over actual ephemeral loopback TCP/TLS sockets and distinct Ed25519
signer keys. 15 mandatory live tests cover valid evidence without
authorization, refused connections, disconnect, truncation, invalid
padding, wrong signer/role, replay, expiry, incomplete signed controls,
substituted resource/hold/checkpoint, and wrong CA/hostname. The
stalled witness test records an actual timeout while the peer is still
held open and bounds its duration; a negative control extends the
deadline to ten seconds and requires detection of fixture hold expiry.
Fresh CI pending.

The test uses one runner, process and certificate/CA, with synthetic
time, fence plan and control observations. It is not an independent
physical fence or actual out-of-band provider integration. No
infrastructure operation, hold/release enforcement, client
authentication or authorization is added. Independent deployment
and production acceptance remain outstanding.


## Phase 3.4B.6F.5E.5A — external hold read-back boundary

Head 488fa4d passed all fifteen workflows, 888 regression tests,
15 live TLS fence tests and the multi-engine gate. Codex reported no
major issues. No actual infrastructure provider has been selected.
This increment defines a read-only external hold port and strict
snapshot contract. The application monitor requires the same active
hold, exact resource and transition, all isolation controls and
unchanged provider revision before and after the signed fence
evidence verifier. Missing, conflicting, unavailable or changed
state denies; no retries or fallback. Thirteen synthetic tests
cover exact identity, read order, incomplete controls, revision
changes, verifier failure and malformed state. Fresh CI pending.

A real provider must supply authenticated linearizable bounded
read-back with nonreused revision values advanced on every relevant
change, including release and reacquisition. This is a contract,
not proof that a provider satisfies it. The monitor accepts a
trusted injected verifier; it cannot enforce dependency provisioning,
bound a hung callback, prove freshness after the last read, or
make the checks atomic. No acquire, release, power command, physical
fence or production authorization is implemented. A concrete
provider, durable hold lifecycle, actual isolation tests and
independent production acceptance remain required.


## Phase 3.4B.6F.5E.5B.1 — PostgreSQL hold metadata reader

Head f9c1e58 passed all fifteen workflows, 901 regression tests,
and the multi-engine gate. Codex reported no major issues.
The provider-neutral staging increment adds a versioned canonical
full-plan digest, a namespace-pinned read-only PostgreSQL adapter,
and a metadata schema with a dedicated SELECT-only reader role.
The query reads the latest revision for the exact namespace/hold,
including inactive rows; mismatched resource/plan and malformed
state deny without fallback. Standby reads are rejected by the query.
Eleven mocked driver tests cover identity, latest-state semantics,
strict row types, revision bounds, unavailable state and cleanup.
Fresh CI pending; live migration and role tests are outstanding.

This is only a database read-back of published metadata, NOT a
production external hold reader satisfying the provider contract.
The schema owner can rewrite rows; no controlled publication,
monotonic append enforcement, provider freshness or independent
physical isolation is established. No runtime publisher is granted.
A concrete provider, protected publication lifecycle, authenticated
linearizable provider state, bounded I/O, actual fence and release
enforcement, and independent acceptance remain blockers. No
authorization is introduced.


### Phase 3.4B.6F.5E.5B.1 — typed negative-test correction

Head 988f2b2 passed 13 of 15 workflows, all 912 regression tests
and the existing live fixture. Codex reported no major issues.
Both Harness workflows failed their multi-engine quality gate on
all three Python versions due to MYPY-assignment at line 78 of
tests/test_postgres_fence_hold.py. The malformed-row fixture was
inferred as list[str] while intentionally injecting None and bool.
Declare that fixture as list[object], preserving the negative cases
and all production logic. No suppression, audit configuration or
threshold change. Fresh CI/review pending; live verification of the
new fence metadata migration is still outstanding.


## Phase 3.4B.6F.5E.5B.2 — controlled metadata publication

Head fdf2b5b passed all fifteen workflows, 912 regression tests
and the multi-engine gate. Codex reported no major issues.
The second migration grants a separate publisher role only execution
of a fixed SECURITY DEFINER append function, with explicit search
path and exact latest predecessor comparison (identity, revision
and all control flags). The next revision must be exactly +1; the
existing primary key prevents two competing successors from both
committing. An inactive hold is terminal under this conservative
policy; a fresh hold requires reviewed owner bootstrap and a distinct
identity. The Python adapter validates the complete receipt before
commit, uses bounded server settings and synchronous_commit on,
and denies unconfirmed commit without retry. Eleven mocked tests
exercise successor, receipt, release metadata and failures.
Fresh CI pending; live SQL and privilege/concurrency tests outstanding.

This is publication of observations, not physical fencing or release.
The publisher is trusted and can append for any bootstrapped hold
in the dedicated database. The privileged owner can rewrite history;
restore/failover, durable external provider revision and publication
freshness are not established by this migration. An acknowledged
append is not proof of isolation; a false result does not prove
rollback. No authorization or production provider integration added.


## Phase 3.4B.6F.5E.5B.3 — live fence metadata integration

Head 87781ed passed all fifteen workflows, 923 regression tests
and the multi-engine gate. Codex reported no major issues.
The disposable witness PostgreSQL fixture now creates a separate
fence database and least-privilege login roles, applies both
migrations, and seeds a reviewed synthetic hold. Five mandatory
live tests exercise actual TLS driver connections, reader/publisher
privilege denials, direct SQL invalid predecessor/identity/isolation
checks, eight concurrent successor attempts with exactly one winner,
terminal inactive state, outage and crash recovery. History counts
and revision bounds verify that rejected operations did not append
extra records. Fresh CI pending.

This tests the metadata database, not the external physical provider.
The same runner, witness cluster and synthetic controls do not
establish independent failure domains, provider freshness, complete
event publication or restore/failover rollback protection. No live
infrastructure fencing, release operation or authorization added.


## Phase 3.4B.6F.5E.5B.4 — composed hold evidence and revision ABA test

Head b2983fe passed all fifteen workflows, 923 regression tests,
five live fence metadata tests and the multi-engine gate. Codex
reported no major issues. This increment adds two mandatory live
tests using a separate synthetic hold: actual PostgreSQL read-back
and publication plus real Ed25519 verification. A stable hold
matches without authorizing anything. During a second verification,
the witness callback publishes a lost control and then restores
the identical controls at a higher revision. The monitor must deny
with fence-hold-changed even though all final flags match the first
read. Both commits and history counts are asserted; the restored
revision and history are checked after the existing fixture crash.
Fresh CI pending.

These are same-runner database and signature tests, using synthetic
clock and controls, not a real physical provider or a deployed
signer service. The metadata adapter cannot establish physical
state, completeness of publication or atomic admission. Phase
5E.5C requires selection and provisioning of a real independent
provider and controlled staging resources before actual physical
fencing tests. No real resource operation or authorization added.


## Phase 3.4B.6F.5E.5C — physical provider acceptance gate (blocked)

Verified head 1e89edc: all fifteen CI workflows passed, with 923
regression tests, seven mandatory live fence metadata tests, and
the multi-engine quality gate (215 scanned files). Codex completed
with no reported findings. These are repository CI results, not
independent production security acceptance.

No physical provider, independently administered staging resources
or provider credentials have been provisioned. Do not treat the
PostgreSQL hold reader/publisher, loopback TLS signers or simulated
control flags as a production fencing mechanism. Do not bind them
to runtime admission as substitutes for actual isolation.

### Provider selection and deployment inputs

The deployment owner must supply an explicitly approved staging
environment and select a provider capable of enforcing the three
controls together: old writer power-off, persistent restart
inhibition, and revocation of every write-capable access path.
Examples of candidate environments are a cloud control plane or
an independently administered hypervisor with storage/network
access controls. A candidate is not accepted merely because it
can stop a VM or disconnect a network interface.

Record the provider and account/project scope, canonical immutable
resource identities, old primary and replacement mapping, isolation
and revision semantics, authenticated endpoints, separate controller
and witness trust roots, bounded operation timeouts, and the
operator-controlled recovery procedure. Credentials belong in the
protected deployment, never in the repository, PR or test logs.
Confirm the staging targets are disposable and have no production
dependencies before any isolation operation.

### Mandatory acceptance evidence

All of the following are unverified against a real provider.
Store sanitized results with exact tested commit, provider scope,
staging resource identities, hold identity, observed revisions and
independent reviewer approval. Missing or ambiguous evidence denies.

| Requirement | Minimum staging evidence |
| --- | --- |
| Resource binding | Wrong account, resource, hold or transition is rejected without acting on an unintended target. |
| Actual isolation | Independent observation confirms the old writer cannot run or write; connectivity loss alone is insufficient. |
| Persistent restart inhibition | Restart/autorecovery attempts while the hold is active do not re-enable the old writer. |
| Complete write revocation | Existing and new write paths, including alternate credentials and direct storage access in scope, cannot bypass isolation. |
| Durable hold identity | Provider restart, controller loss and repeated requests do not clear or silently replace an active hold. |
| Fresh independent read-back | Authenticated provider state is current; stale, replayed, unavailable or conflicting views deny. |
| Monotonic revision | Control loss/restoration and release cannot reuse an earlier revision; rollback or restore uncertainty denies. |
| Concurrent requests | Competing requests cannot admit two writers or release another hold; ambiguous outcomes require reconciliation. |
| Partition and timeout | Lost acknowledgements, partial completion, witness outage and partition fail closed without automatic release or unsafe retries. |
| Protected release | Only an independently reviewed operator process may release a terminal hold after confirming safe topology and no old writer access. |
| Independent failure domains | Actual separation of provider controls, witness and database recovery authority is demonstrated, not inferred from distinct local processes. |

The owner of the staging environment must approve the scope before
tests that change resource state. Never perform these tests on
production systems or unrelated resources. A failed test leaves
admission disabled; recovery is an explicit reviewed operation.

### Exit criteria and subsequent work

Do not close 5E.5C until a concrete adapter and the above staging
evidence have been independently reviewed. A metadata-only adapter
or an additional synthetic fixture cannot satisfy this exit gate.
Phase 5F must subsequently bind admission and writer epoch to
atomic enforcement rather than a sequence of successful observations;
phase 6 must demonstrate acknowledged claim durability, exclusive
writer safety and recovery across real independent failure domains.
The independent security review and production acceptance remain
required. Until then no execution, promotion or admission is authorized.
