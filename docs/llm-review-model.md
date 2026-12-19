# LLM-assisted review — contract v1 (offline provider boundary)

## Authority boundary

The deterministic report remains authoritative. This increment is a local
library contract only: no concrete model provider, network call, CLI switch, credentials,
source execution, autonomous patches or release approval. A future adapter
must be explicitly enabled by a trusted operator. Model output is untrusted
advisory data, never an AuditEngine result or a replacement for the report.

## Evidence minimization

`build_review_request` accepts a complete report with at most 10,000 finding
occurrences and at least one eligible finding. Any recorded engine status other than
`completed` also rejects the report, even if its error list is empty. It aggregates exact built-in
catalog IDs and fixed graph IDs ARC002/ARC003/MOD001/INT004 by count and catalog
severity. Unknown IDs (including external engine/advisory results) contribute
only to an excluded count; severity mismatch rejects the request. No source
text, filenames, line numbers, messages, remediation strings, commits,
environment variables or error strings enter the serialized request.
Counts and rule IDs still disclose aggregate findings and require operator
approval before any future external transmission.

## Response validation

A locally constructed request has a versioned SHA-256 digest of canonical
aggregate content (including excluded count). The digest is a correlation
identifier, not a signature, authorization, freshness guarantee or unique
run ID. Identical aggregate evidence has the same digest.

The decoded response must be exactly:

```json
{"schema_version":1,"request_digest":"<original digest>","rule_order":["SEC001"]}
```

The order must contain every observed eligible rule exactly once, with
severity nonincreasing. Unknown/missing/duplicate IDs, wrong digest/version,
extra fields, free-form explanation, patches and verdict overrides are rejected.
The validator returns only local evidence objects in the accepted order;
it does not alter the original report. It trusts the original request was
constructed locally, not deserialized from a model.

## Provider interface and raw response boundary

The `ReviewProvider` protocol accepts a locally built immutable
`ReviewRequest` and returns bytes. Trusted application code injects a
provider and the infrastructure decoder; no provider is registered in
the CLI or composition root. `review_report` is disabled by default and
requires the exact boolean `enabled=True`. Incomplete or empty eligible
evidence never reaches a provider. The provider is called at most once,
with no automatic retries. The function returns a separate immutable
`AdvisoryReview` with one of five statuses:

| Status | Meaning |
| --- | --- |
| disabled | No provider call |
| evidence-unavailable | Local evidence is insufficient or invalid |
| provider-failed | The provider raised an exception |
| response-rejected | Raw, decoded or semantic response validation failed |
| completed | Validated local evidence in advisory order |

Untrusted raw responses must be nonempty exact bytes of at most 8,192
bytes. The decoder requires UTF-8 and one JSON value, rejects duplicate
keys (including escaped aliases), nonstandard constants, floating-point
numbers, and container depth beyond two before parsing. The existing
semantic validator still checks exact fields, digest, rule permutation
and severity order. Failure outcomes carry no raw response or provider
exception. The original report, engine statuses and gate verdict remain
unchanged for every outcome.

Only in-memory fake providers are exercised in tests. Opt-in is a local
library control, not authorization to send data externally. Byte checks
occur after the provider returns, so a future transport must independently
enforce the limit while reading, with request deadlines and cancellation.

## Multi-provider consensus (offline)

`review_models` accepts trusted configured `ReviewTarget` entries and a
`TimedReviewProvider` protocol. It is disabled by default, requires exact
boolean opt-in, rejects incomplete evidence, and builds a single local
request shared by each adapter. Configuration permits two to four
participants, with unique lowercase local model labels (1–32 characters)
and distinct adapter object identities. A label or object identity is not
proof of a vendor, trained model, or independent reasoning.

A validated `ReviewBudget` specifies a call limit of two to four, a total
time budget of 1–120,000 milliseconds, and a per-call budget of
1–30,000 milliseconds no greater than the total. An injected trusted
monotonic millisecond clock determines the remaining budget. Each adapter
receives the smaller of its per-call allowance and remaining total time.
The service checks the clock before and after each invocation including
response decoding; a backwards, invalid or failed clock makes the advisory
unavailable. A response at or beyond its deadline is rejected. Calls are
sequential, with no retry, fallback or audited-project registration.

Every response must pass the same raw-byte, JSON and rule-order validation
as a single-provider review. Only unanimous exact rule order produces an
advisory order. Disagreement, a failed adapter, rejected response, or exhausted
budget stops the sequence immediately. Later adapters cannot outvote an
invalid or disagreeing response. The separate immutable outcome records
attempted and validated local labels, status, and consensus evidence only
on completion. Neither partial results nor consensus can modify the
authoritative report or gate. Agreement does not establish correctness.

The supplied timeout is a cooperative adapter contract, not forced
cancellation: a blocking synchronous provider can still overrun it. Local
checks reject late results and prevent subsequent calls, but cannot interrupt
an adapter in flight. Concrete transport implementations must independently
honor deadlines, cancel I/O and enforce the existing 8,192-byte limit during
reading. The call budget limits invocations, not provider tokens, cost or
hidden transport retries. No model provenance, live provider, API credential,
external egress, billing integration or CLI wiring is implemented.

## Before live integration

Require explicit data-egress policy and consent, bounded timeouts and
response bytes, streaming enforcement of the existing strict response limit, provider-specific token/cost caps and enforced no-hidden-retries policy,
endpoint/credential isolation, safe failure handling,
evaluation against representative cases, and independent security review.
No live model integration or production approval is claimed by this contract.
