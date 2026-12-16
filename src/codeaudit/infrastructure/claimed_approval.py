"""Consume verified signed approval content without granting runtime authority."""
from dataclasses import dataclass, field
import hashlib
from pathlib import Path

from ..domain.approval_trust import ApprovalTrustStore
from ..domain.isolated_bundle import TargetBundle, TestSuiteBundle
from ..domain.isolated_tests import IsolatedTestRequest
from ..domain.trusted_signer import TrustedSignerRegistry
from .replay_ledger import claim_manifest
from .signed_approval import assess_signed_approval


@dataclass(frozen=True)
class ClaimAssessment:
    """A committed claim is evidence only, not an execution authorization."""
    approval_matched: bool
    claim_committed: bool
    reason: str
    execution_authorized: bool = field(default=False, init=False)
    runtime_verified: bool = field(default=False, init=False)
    quality_gate_passed: bool = field(default=False, init=False)


def assess_and_claim(
    raw: bytes, *, signer_id: str, signature: bytes,
    signers: TrustedSignerRegistry, store: ApprovalTrustStore, now: int,
    candidate: IsolatedTestRequest, target: TargetBundle, suite: TestSuiteBundle,
    database: Path,
) -> ClaimAssessment:
    """Trusted callers supply independent registries, clock and database.

    This consumes a manifest once in the selected ledger, not globally.
    No runtime invocation, retry or claim release is performed.
    """
    approval = assess_signed_approval(
        raw, signer_id=signer_id, signature=signature, signers=signers,
        store=store, now=now, candidate=candidate, target=target, suite=suite,
    )
    if not approval.approval_matched:
        return ClaimAssessment(False, False, approval.reason)
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    if not claim_manifest(database, digest):
        return ClaimAssessment(True, False, "claim-denied")
    return ClaimAssessment(True, True, "claim-committed")
