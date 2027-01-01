# LLM-assisted review — contract v1 (offline provider boundary)

## Authority boundary

The deterministic report remains authoritative. This increment is a local
library feature with optional local inference. There is no network client, CLI switch, credential use,
source execution, autonomous patches or release approval. The local adapter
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

## Offline protected egress and reservation boundary

`BoundedReviewAdapter` implements the timed-provider port over an injected
`ReviewTransport` and is disabled by default. No concrete network
implementation, endpoint, API key or CLI is configured. A trusted operator
must separately approve the exact canonical request digest, a local
configured route identifier, and a `ReviewCallCap`; these form an immutable
`ReviewEgressPermit`. Route identifiers are not URL strings, authenticated
endpoints, or evidence of independent models. A permit created from the
candidate itself does not independently establish approval. The caller
must supply protected configuration and a shared run-scoped
`ReviewQuota`. No persistent approval, identity verification, expiry or
cross-run replay protection is provided.

Before opening the transport, the adapter rechecks every canonical
evidence row (exact rule ID, fixed severity, sorted unique IDs, integer
count and aggregate finding bound), rejects digest mismatch, and
serializes only the minimized canonical metadata (at most 8,192 request
bytes). Neither a matching digest nor a valid shape proves report
provenance or grants consent independently.

### Resource reservation

The configured call ceilings are 1–32,768 input tokens and 1–4,096 output
tokens. Input and output rates are nonnegative integer micro-US dollars
per million tokens, at most 1,000,000,000 in each direction. These are
trusted configuration values, not current provider prices. Worst-case
configured cost is the sum of the two individually rounded-up products
of token ceiling and rate divided by one million. Integer arithmetic
avoids floating-point rounding down.

The run quota atomically reserves the full input ceiling, output ceiling,
rounded cost, one call and one unique local route before opening
transport. Run limits are 1–4 calls, input/output totals at most the
respective call ceilings times the call limit, and cost at most
1,000,000,000 micro-US dollars. Every failed or completed call consumes
its reservation; no refund, retry or alternate route is automatic.
Rejected reservations do not modify the ledger. The lock prevents
concurrent callers sharing that instance from overspending its
configured reservation limits. The ledger is in memory only and
does not persist across processes or independently created runs.

This is a conservative reservation of configured maxima, not billing
measurement or enforcement of a provider's actual tokenization, fees,
hidden retries or price changes. A future trusted transport must
independently verify input tokens including all fixed prompt overhead
before transmission, enforce output and cost limits through supported
provider controls, and use separately verified current rates.

### Bounded transport contract

An injected transport opens a context-managed stream with the approved
route, canonical bytes, token/cost cap and absolute monotonic deadline.
Each read is requested with a decreasing remaining-time allowance and a
maximum of 1,024 bytes (or less near the limit). Explicit EOF is required;
empty chunks, incorrect types, oversized chunks and more than 8,192
response bytes reject the call. One final byte is permitted to be requested
when the response reaches the exact limit to distinguish EOF from overflow.
Clock validity and deadlines are checked around opening, individual reads,
and context exit. No partial body or provider exception is returned.
The existing application continues to require strict JSON and semantic
validation after transport; bytes alone are no advisory result.

A real implementation must honor deadlines and abort blocked I/O, enforce
read limits before allocating bytes, close or cancel the stream even on
failure, bind the opaque route to a protected approved HTTPS endpoint,
isolate credentials, forbid redirects/hidden retries/fallback and cap
provider tokens/cost. Local checks cannot force a blocking trusted
implementation to return, prevent it from allocating too much internally,
or attest its actual destination. Automated tests use synthetic responses and real process lifecycle checks. The static gate is not modified.

## Optional local llama.cpp review

Install a trusted build of [llama-cpp-python](https://llama-cpp-python.readthedocs.io/en/latest/api-reference/)
in a separate operator environment with CodeAudit. Supply a verified, locally
stored GGUF model that supports plain completion. No weights are downloaded.
Keep the model, dependencies, main script and import paths outside the audited
checkout. Run from a protected working directory using a regular script with
an `if __name__ == "__main__":` guard because the worker uses spawn.
Do not pass model paths or permissions from the scanned repository.

The trusted caller supplies a complete report and an independently approved
digest from `build_review_request(report).digest` after reviewing the minimized
metadata. Never grant approval automatically. Example for one run:

```python
from pathlib import Path
from codeaudit.application.llm_review import review_report
from codeaudit.domain.review_egress import ReviewCallCap, ReviewEgressPermit, ReviewRunLimit
from codeaudit.infrastructure.local_llama import LocalLlamaProvider
from codeaudit.infrastructure.review_quota import ReviewQuota
from codeaudit.infrastructure.review_response import decode_review_response


def advise(report, approved_digest):
    cap = ReviewCallCap(2048, 512, 0, 0)
    permit = ReviewEgressPermit("local-llama", approved_digest, cap)
    quota = ReviewQuota(approved_digest, ReviewRunLimit(1, 2048, 512, 0))
    provider = LocalLlamaProvider(Path("/opt/models/reviewer.gguf"), permit, quota, enabled=True)
    return review_report(report, provider, decode_review_response, enabled=True)
```

The worker tokenizes the entire prompt, forwards those exact IDs and limits
generation to the approved token count. It requires a stop event and caps
UTF-8 output at 8192 bytes. Only the validated ordering is advisory. Missing
runtime, model load failure, timeout or truncation fails the provider. Invalid
JSON or an invalid ordering rejects the response. No retries or cloud fallback.
Zero rates mean no remote provider charge. Local CPU, memory and energy use
are outside the ledger.

The default 30-second budget includes model loading. Process startup and
OS cleanup can delay return. A child process is not a sandbox. It inherits
the operator environment and native code can emit diagnostics. Use a clean
environment without credentials and enforce resource and network isolation
externally. Model provenance, actual inference quality and native runtime
compatibility require separate evaluation before deployment.

## Before external integration

Require explicit data-egress policy and consent, bounded timeouts and
response bytes, streaming enforcement of the existing strict response limit, provider-specific token/cost caps and enforced no-hidden-retries policy,
endpoint/credential isolation, safe failure handling,
evaluation against representative cases, and independent security review.
No live model integration or production approval is claimed by this contract.
