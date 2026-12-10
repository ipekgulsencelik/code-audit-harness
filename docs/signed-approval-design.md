# Phase 3.4B.4B — signed approval design

Status: proposed; no signature verification or runtime authorization implemented.

Use Ed25519 through a maintained cryptographic library, not a custom
implementation. Preserve the dependency-free static gate; assess an optional
extra with a locked, audited dependency set and dedicated mandatory CI.

## Protocol
- A protected registry binds unique signer IDs to exact public keys,
  validity windows and revocation status.
- Verify a detached 64-byte Ed25519 signature over a versioned,
  domain-separated message containing the signer ID and exact bounded
  manifest bytes, with unambiguous length framing.
- Reject unknown/revoked signers, malformed fields, expired keys and invalid
  signatures before parsing the manifest.
- Independently require the active manifest pin from the existing registry
  and reuse exact policy, target and suite binding.
- Trust registry provisioning and clock must be independent of target input.
- All execution, runtime and quality authorization flags remain false.
- Replay prevention and protected persistent registry provisioning are separate
  prerequisites; signature validity alone does not provide freshness.

## Acceptance gates
Require positive known-answer vectors and negative tests for wrong key,
signature mutation, signer substitution, manifest drift, invalid lengths,
revocation, validity boundaries, missing verifier and bundle mismatch.
Test both optional dependency installed and absent paths, the supported
Python matrix, locked release builds and all four Docker workflows.
No merge until implementation, tests and review are complete.
