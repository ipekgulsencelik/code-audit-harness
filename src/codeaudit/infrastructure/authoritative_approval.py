"""Require an independent replay authority before committing a local claim."""
import hashlib
from pathlib import Path

from ..domain.approval_trust import ApprovalTrustStore
from ..domain.isolated_bundle import TargetBundle, TestSuiteBundle
from ..domain.isolated_tests import IsolatedTestRequest
from ..domain.replay_authority import ReplayAuthority
from ..domain.trusted_signer import TrustedSignerRegistry
from .claimed_approval import ClaimAssessment
from .replay_ledger import claim_manifest
from .signed_approval import assess_signed_approval


def assess_authoritative_claim(
    raw: bytes, *, signer_id: str, signature: bytes,
    signers: TrustedSignerRegistry, store: ApprovalTrustStore, now: int,
    candidate: IsolatedTestRequest, target: TargetBundle, suite: TestSuiteBundle,
    database: Path, authority: ReplayAuthority,
) -> ClaimAssessment:
    """Reserve verified content externally, then claim locally.

    The authority must be provisioned independently by a trusted caller.
    A lost response or failed local claim may consume the reservation.
    There is intentionally no fallback, release, or execution authorization.
    """
    approval = assess_signed_approval(
        raw, signer_id=signer_id, signature=signature, signers=signers,
        store=store, now=now, candidate=candidate, target=target, suite=suite,
    )
    if not approval.approval_matched:
        return ClaimAssessment(False, False, approval.reason)
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    try:
        reserved = authority.reserve_once(digest)
    except Exception:
        return ClaimAssessment(True, False, "authority-unavailable")
    if reserved is not True:
        return ClaimAssessment(True, False, "authority-denied")
    if not claim_manifest(database, digest):
        return ClaimAssessment(True, False, "claim-denied")
    return ClaimAssessment(True, True, "authoritative-claim-committed")
