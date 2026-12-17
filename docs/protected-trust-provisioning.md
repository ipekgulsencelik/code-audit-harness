# Protected trust provisioning — phase 3.4B.5

Status: initial implementation on a branch stacked on PR #52. No runtime
authorization is introduced.

The loader accepts a single versioned UTF-8 JSON snapshot with exactly
schema_version (integer 2), generation, signers and approvals. Both lists contain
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
Trust anchor distribution, durable generation storage, revocation freshness,
authenticated time, protected identity and operator provisioning are not
implemented. Revocation must not be inferred solely from file permissions.
No candidate-supplied registry, clock or digest may authorize execution.

Seventeen new tests cover exact-byte pinning, malformed schemas, duplicates,
revocation, private file access, missing files, permissions and link/FIFO
rejection. CI and security review are pending. The parent branch passed
556 tests per supported Python version and 18/18 push/PR jobs.

## Versioned current-anchor loading

Run 49821140332 passed all 573 tests per Python version but failed the
multi-engine quality gate due to a missing test fixture type annotation.
That annotation was corrected. The new schema requires generation in
1..2^63-1; version 1 is rejected without fallback. This incompatible change
is confined to the unmerged feature branch. TrustAnchor binds an exact
snapshot digest, generation and half-open validity interval. The explicit
current loader requires the externally authorized current generation (named
generation_floor in the API) to equal the anchor and snapshot generation,
and an independently trusted time within the anchor interval. Eight new
tests exercise stale and future generations, expiry, malformed metadata,
rotation and revocation. The lower-level pinned loader is not a current
admission check. A stale snapshot plus stale external metadata and clock
can still pass: no actual external monotonic store, protected clock,
authenticated distribution or atomic rotation protocol is implemented.
New CI and independent security review remain pending. No execution authority.

## Independent PostgreSQL generation authority candidate

A separate migration creates an append-only generation history with unique
positive bigint generations, unique snapshot digests and bounded validity
intervals. Reader and publisher roles are distinct; neither receives UPDATE,
DELETE, TRUNCATE or schema CREATE permissions from the migration. The trusted
owner must bootstrap generation 1 explicitly. The reader returns the highest
generation or no anchor on empty, invalid or unavailable data. The publisher
uses a single parameterized compare-and-append statement, requiring the
previous generation and digest to match the current row and the proposed
generation to increment exactly once. Unique constraints arbitrate competing
publishers. A matching returned receipt and confirmed commit are required;
ambiguous commit or cleanup failure denies success without automatic retry.

The publisher is trusted: direct INSERT privileges do not enforce the adapter's
sequential policy against a malicious publisher. Deployment must separately
restrict role inheritance, owner access and database restoration. The adapter
is not yet connected to the snapshot loader or admission path. A separate
protected continuity witness and writer fencing are still needed to detect
rollback of the authority itself. Current reads are not atomic with later
runtime admission or revocation. Clock, authenticated anchor distribution,
real database concurrency/permissions tests and production HA are outstanding.
Ten new mocked driver-contract tests await CI. No runtime authorization.

## Live generation authority tests

The mandatory disposable PostgreSQL fixture now provisions a distinct trust
database with separate owner, reader and publisher roles, independent random
test credentials, TLS and SCRAM. The trusted owner applies the migration and
explicitly seeds generation 1. Five live tests cover rotation and stale
predecessor rejection, eight concurrent publishers with a single winner,
historical digest reuse rejection, reader write denial, and publisher history
mutation/DDL denial. Positive controls confirm that valid publication works.
The fixture shares the replay database's test cluster and does not prove
independent production failure domains. Direct publisher INSERT is still a
trusted operator capability; database-side sequencing enforcement, continuity
witness and atomic admission are not implemented. Fresh CI is pending.

## Database-enforced rotation (migration 002)

Run 49823007660 passed 577 regression and 19 live tests per Python version
(596 total), with all nine push jobs successful. The earlier OOM probe
also passed on rerun. Migration 002 removes direct publisher INSERT and
exposes only a schema-qualified SECURITY DEFINER rotation function owned by
the dedicated non-login owner. Its search_path is pg_catalog, pg_temp;
all application objects are schema-qualified. PUBLIC and reader execution
are revoked in the creation transaction, and only the publisher receives
EXECUTE. The function independently validates bounded generation arithmetic,
digest and interval shape, the current predecessor and the exact successor.
Unique constraints prevent competing commits and reuse of historical digests.
The Python publisher calls the function with bound parameters and checks its
receipt before commit. Three additional live tests exercise raw INSERT denial,
reader function denial and direct invalid rotation calls with a valid control.
The previous concurrency and role tests remain mandatory.

The publisher is still trusted to choose legitimate snapshots and metadata.
Neither the database function nor the adapter authenticates approval contents,
proves revocation freshness or guarantees durability after authority rollback.
The owner, role inheritance, transaction configuration, external continuity
witness, trusted clock and HA/fencing remain deployment prerequisites.
Apply both migrations as the dedicated owner; do not run them as the worker.
New CI is pending. No runtime authorization is introduced.

## Independent continuity witness boundary

TrustAnchorSource is a domain read port for the complete current anchor.
The witnessed loader requires two distinct source objects, matching exact
TrustAnchor values (digest, generation, and validity), and a trusted time.
It verifies the protected snapshot bytes and generation, then re-reads both
sources and rejects if either observation fails or the anchor has changed.
There is no cached or single-source fallback. Twelve tests use protected
real files and mocked sources, covering mismatched generations, same-generation
digest and validity mismatch, outage, expiry, rotation and changed bytes.

The PostgreSQL reader structurally satisfies the source port. Two instances
of that reader alone are not proof of independent storage or administration.
A real witness must have separate credentials, independently protected
continuity state and restore policy, and a trusted publication protocol.
This increment does not implement a durable witness service, coordinated
publication, trusted time, network deadlines or atomic admission across
rotation. Repeated reads reduce but do not eliminate time-of-check/time-of-use
races; simultaneous rollback of both sources remains outside this guarantee.
No execution authority is introduced. New CI and security review are pending.

## Durable witness candidate and witnessed publication

Run 49824194083 passed 589 regression tests and 22 live tests per Python
version (611 total); all nine push jobs passed. The new application use case
requires exact predecessor agreement, commits the witness first, verifies
its successor, then commits the authority and reads back both full anchors.
Only exact True acknowledgements are accepted. Partial or ambiguous writes
are denied without compensation, rollback of the committed generation,
or automatic retry. A mismatch blocks the witnessed loader; an operator
must reconcile reviewed metadata and staged snapshot bytes. A successful
publication is not runtime authorization or an atomic distributed commit.

The new live fixture separately initializes a PostgreSQL witness cluster
on port 55434, with distinct storage directory, admin identity and randomly
generated reader/publisher credentials. It reuses the existing controlled
rotation migrations and adapters, rather than implementing a second database
protocol. Two named live tests check successful dual publication and snapshot
loading, partial publication denial, and retained witness state after an
immediate shutdown/restart. Eight additional unit tests exercise ordering,
predecessor agreement, ambiguous acknowledgement and readback failures.
The new 621-test package awaits CI verification.

The witness and authority still share one CI runner, OS account and test TLS
certificate/CA. This does not establish independent production failure domains
or resistance to coordinated rollback. Production needs independently managed
storage and identities, trusted bootstrap, authenticated snapshot staging and
publication, bounded service calls, trusted time, fencing, recovery procedure
and atomic admission policy. This fixture deliberately simulates an incomplete
publication, not an actual backup restore. It does not authorize execution.

## Trusted time contract and temporal snapshot checks

A TrustedClock port exposes a fresh authenticated UTC observation with
inclusive earliest/latest Unix-second bounds. TrustedTimeWindow rejects
uncertainty wider than two seconds and requires its entire interval to fit
inside an anchor's half-open validity window. These conservative thresholds
are initial policy choices, not deployment-specific measured guarantees.
GuardedClock serializes observations and latches denial on missing, malformed,
regressing or excessively slow observations, monotonic regression or a
stall detectable from elapsed monotonic time (two-second drift allowance).
There is no fallback to the system wall clock. The elapsed-time check is
local and cannot detect every gradual clock drift, process restart, suspend,
forged monotonic source or blocked call. The upstream source must enforce
transport deadlines and independently authenticated freshness; the guard
only rejects slow responses after they return.

The temporal witnessed loader reads the clock before and after validating
both anchors and the protected snapshot, checks both uncertainty intervals
against the same anchor and denies a backwards observation or changed
anchor. It does not yet evaluate signer and approval validity over the full
interval at runtime admission. Sixteen additional tests cover temporal
boundaries, clock failures and snapshot expiry during loading. No authenticated
production clock adapter, persistent clock high-water mark, atomic runtime
admission or execution authority is implemented. New CI is pending.

## Nonce-bound signed time observations

SignedTimeSource implements the TrustedClock read port using an injected
challenge-response transport and an independently pinned 32-byte Ed25519
public key. Each request generates a fresh 32-byte cryptographic nonce.
The exact 112-byte response comprises the echoed nonce, two unsigned
big-endian eight-byte UTC-second bounds, and a 64-byte signature over the
48-byte body prefixed by the domain codeaudit:trusted-time:v1 and a NUL byte.
The trusted time service must sample its accurate uncertainty interval after
receiving the challenge and sign that challenge and interval together.
The client verifies the nonce and signature, rejects malformed bounds,
and conservatively adds the entire elapsed local monotonic time rounded up
to the latest bound. Observations outside the two-second uncertainty budget
or taking longer than two seconds are denied, without cached fallback.
Fourteen new tests exercise real signatures, replay, tampering, wrong key
and domain, malformed intervals and response shape, delay and unavailable
crypto/transport. The existing locked Ed25519 CI requirement applies.

This is an application-level verification protocol, not standardized NTS or
Roughtime, and has not received independent cryptographic review. No remote
time server, network transport, source key provisioning/rotation, hard network
deadline or authenticated time service deployment is implemented here.
The injected transport must impose hard response limits and deadlines before
returning bytes. The signer must independently ensure accurate UTC and use a
dedicated key distinct from approval keys. The client cannot prove clock
accuracy, trusted monotonic behavior or prevent a compromised signer from
signing false time. No runtime authorization is introduced. New CI is pending.

## Bounded TLS time transport

Run 49827449847 passed 627 regression and 24 live tests per Python version
(651 total), with all seven workflows successful. The new TlsTimeTransport
uses a trusted numeric IPv4 address, explicit TLS hostname and separately
provisioned CA file. TLS 1.3, certificate and SAN hostname validation are
mandatory. There is no default CA lookup, proxy, DNS lookup, redirect,
plaintext fallback or candidate-provided URL. One connection carries a
32-byte nonce and a single 112-byte response frame. The client consumes
only that frame and closes the connection; trailing bytes are not inspected.
Socket operations share a 1.5-second monotonic deadline, recomputed before
connect, handshake, send and each read. The signed-time verifier continues
to apply its independent uncertainty and elapsed-time checks. This is not
an OS-enforced hard real-time guarantee; scheduling and TLS processing can
affect actual elapsed time. CA loading occurs during trusted initialization.
Six unit tests and four loopback TLS integration tests cover configuration,
fragmentation, truncation, cumulative deadline, real signature exchange,
wrong CA and wrong hostname. The fixture reuses the disposable PostgreSQL
fixture certificate and a synthetic UTC interval, not a real time service.
The expected new total is 661 tests; CI remains pending.

Production still needs independently administered time service deployment,
protected endpoint and key provisioning, source accuracy monitoring, network
policy, key rotation, a trusted bootstrap clock for TLS certificate validity,
and independent review of the application protocol. No execution authority.

## Temporal signed approval verification

The temporal approval adapter accepts the existing immutable signer registry
and approval pin store only from trusted provisioning, and reads a trusted
clock before and after ordinary signed approval verification. It requires
both endpoints of the initial uncertainty interval to be within each
record's validity interval, and rechecks the same signer key and approval
pin at the final latest bound. Since each immutable record has one half-open
validity interval, these checks cover the entire observed interval. Missing
or regressing time, revoked records, expired validity and signature/content
mismatch deny approval. Fourteen new tests with the locked Ed25519 backend
cover positive content matching and temporal denial paths. Expected total:
675 tests. New CI remains pending.

The temporal adapter is content-only and does not reserve the manifest,
verify runtime isolation, authorize execution, or grant a quality gate pass.
The caller must establish that both registries belong to the same current
witnessed snapshot. The adapter does not re-read anchor state after verifying
content, nor does it atomically bind the verification to reservation or
execution. Concurrent trust rotation and later expiry remain admission
concerns. No existing point-in-time assessment is promoted to runtime authority.

## Runtime pre-admission evidence (phase 3.4B.6A)

Run 49832333013 at fcdfcf231ba6e930ce3d05263e35e3b72586bdda passed 659
regression and 28 live tests per Python version (687 total); all nine push
jobs passed. The separate dependency-free fallback test intentionally skips
six crypto-only cases before the mandatory locked backend is installed.
The full suite includes the twelve pre-admission tests using real protected
files and separate SQLite test ledgers, mocked trust sources and real Ed25519.
The composed pre-admission adapter loads the exact witnessed anchor and
snapshot, verifies the signed request and time windows, rechecks trust,
reserves the manifest externally and locally, and repeats trust and temporal
verification. Confirmed observations are recorded separately from denial;
uncertain reservations are never retried or released. The evidence result
always has execution_authorized, runtime_verified and quality_gate_passed
set to False, including its positive path. It is not an admission token.

The extended mandatory live witness fixture now uses a deterministic
TEST-ONLY signing key and synthetic clock, real signed manifest and protected
snapshot, separate PostgreSQL authority/witness clusters, PostgreSQL replay
reservation and local SQLite claims. It checks positive evidence and denial
after local ledger recreation. A separate named partial-rotation case preserves
the existing mismatch and crash-recovery checks. Expected total: 688 tests;
new CI remains pending. The fixture does not use the remote TLS time adapter
in this composed flow, does not execute candidate code, and shares the same
runner and authority/replay cluster. Actual independent recovery domains,
atomic trust/expiry/replay admission, fencing and production deployment are
not established. Repeated observations do not eliminate TOCTOU races.

## Atomic generation-bound reservation candidate (phase 3.4B.6C)

Run 49834228451 at 740f8064610751a7b93afc85493771d3db69da00 passed 659
regression and 29 live tests per Python version (688 total). All nine push
jobs passed. PR #53 is stacked on PR #52 and remains unmerged.

Migration 003 is an experimental unified PostgreSQL authority schema, applied
only after both trust migrations and replay migration 001 under the same
trusted owner. It revokes the legacy replay worker's column INSERT privilege
and provides a restricted SECURITY DEFINER reservation function to a separate
admission worker. The function requires READ COMMITTED, takes a SHARE table
lock on generations (conflicting with the ROW EXCLUSIVE lock of rotation),
reads the exact current generation and full anchor metadata, checks the
supplied bounded time interval, inserts into the existing global manifest
claim table, and binds the claim to the trust generation and observed time
interval in the same transaction. The lock is held until transaction end.
Existing claim digests remain consumed across generations. Direct table
writes are not granted to the new worker. The adapter acknowledges only an
exact manifest/anchor/generation receipt followed by confirmed commit; it
never retries ambiguous results. Ten unit tests and seven live PostgreSQL
cases are added (705 expected tests). New CI is pending.

This is single-database reservation atomicity, not atomic distributed
admission. The new fixture uses an isolated experimental database and seeds
one historical claim. Production must never activate a second replay
namespace: fence all legacy writers, migrate and independently reconcile
all historical claims, verify role grants and recovery continuity before any
cutover. No production migration or cutover is performed. The supplied time
window is not authenticated by SQL; the caller must verify approval, time
and witness independently. The witness can still change outside this
transaction; time can expire before execution; local commit does not prove
HA durability or fencing. The adapter is not wired to pre-admission or an
executor. No execution authorization, runtime verification or quality gate
pass is granted by the reservation itself.


## Unified reservation composition (phase 3.4B.6D)

An explicit evidence-only entry point composes the unified generation-bound
reservation port with the existing witnessed approval flow. Immediately
before the external claim it checks a fresh guarded time window against the
anchor, signer and approval pin. It forwards the exact verified anchor and
window to the bound reservation authority, then retains the existing local
claim and final trust/expiry rechecks. There is no fallback to legacy
reservation, retry or compensation after ambiguous results. The two entry
points are deployment alternatives, not parallel replay namespaces.

Five regression tests cover exact anchor/time forwarding, denial without
fallback, ambiguous acknowledgement, expiry before reservation and witness
rotation after a claim. These use a mocked bound authority; the composed
unified PostgreSQL integration and deployment cutover remain unverified.
CI is pending. No runtime permission, runtime verification or quality gate
pass is introduced; external witness agreement and execution are still not
atomic with the database reservation.


## Composed unified PostgreSQL fixture (phase 3.4B.6E)

The preceding composition passed all seven push and seven PR workflows at
e74f368e42a7d06bd198e99e93142fe00d0afc36. The mandatory disposable fixture
now creates a separate unified-trust witness database on the separately
initialized witness cluster. The two new live cases publish fresh matching
anchors, use actual Ed25519 approval signatures and protected snapshots,
reserve against the unified PostgreSQL authority and exercise a private
SQLite ledger. They check successful evidence without runtime authority,
replay denial after local ledger recreation, and that invalid signatures do
not consume the valid reservation. The existing standalone reservation,
crash and promotion cases remain mandatory. Fresh CI is pending.

The fixture uses synthetic time, separate test databases and credentials
on one disposable runner with a shared test CA. It does not demonstrate
production independence, real clock accuracy, fencing, production migration
or atomic admission through execution. No audited source is executed.

The first composed-fixture push (49840119205) reached the architecture/design
self-audit but failed it on all three Python versions. The Python 3.12 log
confirms both new live cases passed. The fixture's credential environment
variable name was assigned to a variable called secret, which matches the
SEC005 literal heuristic. Rename it to env_name, retaining environment-only
credential loading and all blocking rules. Fresh CI is required to confirm
the diagnosis and correction.


## Guarded clock cumulative stall correction

The corrected F.1 head 5d4bef4 passed all seven push and seven PR workflows.
Codex review identified a P2 defect: successive short reads renewed the drift
allowance even when an authenticated UTC source was frozen. The guard now
retains the strongest projected UTC lower bound (earliest reported second
minus monotonic read-end timestamp) across its lifetime. Each subsequent
read compares the latest reported second with the prior projected bound at
read start, allowing the existing two-second drift budget only once rather
than per call. Forward progress can strengthen but never weaken the bound.
Regressing or stalled observations latch denial without fallback.

Four regression tests cover frequent frozen reads, a stall after forward
progress, healthy frequent reads and cumulative slow progress. Synthetic
fixed-UTC PostgreSQL composition fixtures explicitly inject fixed monotonic
time for determinism; they do not exercise real clock accuracy. The dedicated
clock tests exercise elapsed-time behavior. This remains a process-local
sanity check; restart, authenticated source accuracy, monotonic integrity,
long-term oscillator drift and real-world time-service deployment remain
external concerns. A long-lived guard can conservatively deny if cumulative
drift exceeds policy; trusted revalidation is required. Fresh CI pending.
