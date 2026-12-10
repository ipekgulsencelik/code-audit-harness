"""Detached Ed25519 verification with an optional cryptographic backend."""
from ..application.run_approval import ApprovalAssessment
from ..domain.approval_trust import ApprovalTrustStore
from ..domain.isolated_bundle import TargetBundle, TestSuiteBundle
from ..domain.isolated_tests import IsolatedTestRequest
from ..domain.trusted_signer import TrustedSignerRegistry
from .registered_approval import assess_registered_approval
from .run_approval_manifest import MAX_MANIFEST_BYTES


def signature_message(signer_id: str, raw: bytes) -> bytes:
    """Versioned domain separation and unambiguous length framing."""
    identity = signer_id.encode("ascii")
    return (b"codeaudit:run-approval:v1\x00" + len(identity).to_bytes(2, "big")
            + identity + len(raw).to_bytes(4, "big") + raw)


def assess_signed_approval(
    raw: bytes, *, signer_id: str, signature: bytes,
    signers: TrustedSignerRegistry, store: ApprovalTrustStore, now: int,
    candidate: IsolatedTestRequest, target: TargetBundle, suite: TestSuiteBundle,
) -> ApprovalAssessment:
    """Authenticate a registered signer before independent content matching."""
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_MANIFEST_BYTES:
        return ApprovalAssessment(False, "approval-manifest-unverified")
    if type(signature) is not bytes or len(signature) != 64:
        return ApprovalAssessment(False, "invalid-signature-shape")
    if type(signers) is not TrustedSignerRegistry:
        return ApprovalAssessment(False, "signer-registry-unverified")
    key = signers.active_key(signer_id, now=now)
    if key is None:
        return ApprovalAssessment(False, "signer-not-active")
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return ApprovalAssessment(False, "signature-backend-unavailable")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(
            signature, signature_message(signer_id, raw))
    except (InvalidSignature, UnsupportedAlgorithm, ValueError):
        return ApprovalAssessment(False, "signature-unverified")
    return assess_registered_approval(raw, store=store, now=now,
                                      candidate=candidate, target=target, suite=suite)
