# LLM-assisted review — contract v1 (offline foundation)

## Authority boundary

The deterministic report remains authoritative. This increment is a local
library contract only: no model provider, network call, CLI switch, credentials,
source execution, autonomous patches or release approval. A future adapter
must be explicitly enabled by a trusted operator. Model output is untrusted
advisory data, never an AuditEngine result or a replacement for the report.

## Evidence minimization

`build_review_request` accepts a complete report with at most 10,000 finding
occurrences and at least one eligible finding. It aggregates exact built-in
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

## Before live integration

Require explicit data-egress policy and consent, bounded timeouts and
response bytes, strict JSON decoding (duplicate keys rejected), model and
request budget caps, endpoint/credential isolation, safe failure handling,
evaluation against representative cases, and independent security review.
No live model integration or production approval is claimed by this contract.
