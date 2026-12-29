"""Explicitly opt-in advisory orchestration outside the deterministic gate."""
from dataclasses import dataclass
from enum import Enum
from typing import Callable

from ..domain.models import Report
from ..domain.review_evidence import ReviewEvidence, ReviewRequest, build_review_request, validate_review_order
from ..domain.review_ports import ReviewProvider, require_review_response_bytes


class ReviewStatus(str, Enum):
    """Advisory status, not an audit or engine verdict."""
    DISABLED = "disabled"
    EVIDENCE_UNAVAILABLE = "evidence-unavailable"
    PROVIDER_FAILED = "provider-failed"
    RESPONSE_REJECTED = "response-rejected"
    COMPLETED = "completed"


@dataclass(frozen=True)
class AdvisoryReview:
    """Only validated local evidence; no raw provider strings or verdict."""
    status: ReviewStatus
    ordered_evidence: tuple[ReviewEvidence, ...] = ()


def review_report(report: Report, provider: ReviewProvider,
                  decode: Callable[[bytes], object], *, enabled: bool = False) -> AdvisoryReview:
    """Call a trusted provider at most once, only after explicit opt-in.

    Dependencies are supplied by trusted application code, not the audited
    project. This API neither grants external egress nor enforces a transport
    timeout. The authoritative report is never replaced or mutated.
    """
    if enabled is not True:
        return AdvisoryReview(ReviewStatus.DISABLED)
    try:
        request = build_review_request(report)
    except ValueError:
        return AdvisoryReview(ReviewStatus.EVIDENCE_UNAVAILABLE)
    return _evaluate_review_request(request, lambda evidence: provider.review(evidence), decode)


def _evaluate_review_request(request: ReviewRequest, invoke: Callable[[ReviewRequest], bytes],
                            decode: Callable[[bytes], object]) -> AdvisoryReview:
    """Shared response handling for a trusted locally built request.

    Callers must establish opt-in and applicable budgets before invoking.
    """
    try:
        raw = invoke(request)
    except Exception:
        return AdvisoryReview(ReviewStatus.PROVIDER_FAILED)
    try:
        rows = validate_review_order(request, decode(require_review_response_bytes(raw)))
    except Exception:
        return AdvisoryReview(ReviewStatus.RESPONSE_REJECTED)
    return AdvisoryReview(ReviewStatus.COMPLETED, rows)
