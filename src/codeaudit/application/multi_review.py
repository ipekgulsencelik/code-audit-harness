"""Offline multi-provider consensus; never participates in the static gate."""
from dataclasses import dataclass
from enum import Enum
import re
from typing import Callable

from .llm_review import AdvisoryReview, ReviewStatus, _evaluate_review_request
from ..domain.models import Report
from ..domain.review_budget import ReviewBudget
from ..domain.review_evidence import ReviewEvidence, ReviewRequest, build_review_request
from ..domain.review_ports import TimedReviewProvider

_MODEL_ID = re.compile(r"[a-z][a-z0-9-]{0,31}")


@dataclass(frozen=True)
class ReviewTarget:
    """A configured local label and trusted adapter; no model attestation."""
    model_id: str
    provider: TimedReviewProvider


class MultiReviewStatus(str, Enum):
    DISABLED = "disabled"
    INVALID_PLAN = "invalid-plan"
    EVIDENCE_UNAVAILABLE = "evidence-unavailable"
    CLOCK_UNAVAILABLE = "clock-unavailable"
    DEADLINE_EXHAUSTED = "deadline-exhausted"
    PROVIDER_FAILED = "provider-failed"
    RESPONSE_REJECTED = "response-rejected"
    DISAGREEMENT = "disagreement"
    COMPLETED = "completed"


@dataclass(frozen=True)
class MultiReviewResult:
    """Unanimous advisory order only; attempted and validated local labels."""
    status: MultiReviewStatus
    attempted: tuple[str, ...] = ()
    validated: tuple[str, ...] = ()
    ordered_evidence: tuple[ReviewEvidence, ...] = ()


def _valid_target(target: object) -> bool:
    return (type(target) is ReviewTarget and type(target.model_id) is str
            and len(target.model_id) <= 32 and _MODEL_ID.fullmatch(target.model_id) is not None)


def _valid_targets(targets: tuple[ReviewTarget, ...], budget: ReviewBudget) -> bool:
    if type(budget) is not ReviewBudget or type(targets) is not tuple:
        return False
    if not 2 <= len(targets) <= budget.max_calls:
        return False
    if not all(_valid_target(target) for target in targets):
        return False
    return (len({target.model_id for target in targets}) == len(targets)
            and len({id(target.provider) for target in targets}) == len(targets))


def _read_clock(clock_ms: Callable[[], int], previous: int = 0) -> int | None:
    """Require a nonnegative, nondecreasing trusted monotonic millisecond clock."""
    try:
        value = clock_ms()
    except Exception:
        return None
    return value if type(value) is int and value >= previous else None


def _review_model(request: ReviewRequest, target: ReviewTarget,
                  decode: Callable[[bytes], object], timeout_ms: int) -> AdvisoryReview:
    return _evaluate_review_request(
        request, lambda evidence: target.provider.review(evidence, timeout_ms=timeout_ms), decode,
    )


def review_models(report: Report, targets: tuple[ReviewTarget, ...],
                  decode: Callable[[bytes], object], clock_ms: Callable[[], int],
                  *, budget: ReviewBudget, enabled: bool = False) -> MultiReviewResult:
    """Sequential, bounded, unanimous advisory review; no retries or fallback.

    The trusted caller supplies an actual monotonic clock and trusted adapters.
    Time budgets are checked before and after each call including decoding.
    A synchronous adapter cannot be interrupted here; future transports must
    enforce their own deadline and streaming response bound.
    """
    if enabled is not True:
        return MultiReviewResult(MultiReviewStatus.DISABLED)
    if not _valid_targets(targets, budget):
        return MultiReviewResult(MultiReviewStatus.INVALID_PLAN)
    try:
        request = build_review_request(report)
    except ValueError:
        return MultiReviewResult(MultiReviewStatus.EVIDENCE_UNAVAILABLE)
    start = _read_clock(clock_ms)
    if start is None:
        return MultiReviewResult(MultiReviewStatus.CLOCK_UNAVAILABLE)
    return _review_sequence(request, targets, decode, clock_ms, budget, start)


def _call_failure(status: ReviewStatus, elapsed_ms: int, timeout_ms: int) -> MultiReviewStatus | None:
    """The call timeout already includes the remaining total budget."""
    if elapsed_ms >= timeout_ms:
        return MultiReviewStatus.DEADLINE_EXHAUSTED
    if status is ReviewStatus.COMPLETED:
        return None
    if status is ReviewStatus.PROVIDER_FAILED:
        return MultiReviewStatus.PROVIDER_FAILED
    return MultiReviewStatus.RESPONSE_REJECTED


def _review_sequence(request: ReviewRequest, targets: tuple[ReviewTarget, ...],
                     decode: Callable[[bytes], object], clock_ms: Callable[[], int],
                     budget: ReviewBudget, start: int) -> MultiReviewResult:
    deadline = start + budget.total_ms
    previous = start
    attempted: tuple[str, ...] = ()
    validated: tuple[str, ...] = ()
    consensus: tuple[ReviewEvidence, ...] | None = None
    for target in targets:
        now = _read_clock(clock_ms, previous)
        if now is None:
            return MultiReviewResult(MultiReviewStatus.CLOCK_UNAVAILABLE, attempted, validated)
        if now >= deadline:
            return MultiReviewResult(MultiReviewStatus.DEADLINE_EXHAUSTED, attempted, validated)
        timeout_ms = min(budget.per_call_ms, deadline - now)
        attempted += (target.model_id,)
        review = _review_model(request, target, decode, timeout_ms)
        end = _read_clock(clock_ms, now)
        if end is None:
            return MultiReviewResult(MultiReviewStatus.CLOCK_UNAVAILABLE, attempted, validated)
        failure = _call_failure(review.status, end - now, timeout_ms)
        if failure is not None:
            return MultiReviewResult(failure, attempted, validated)
        previous = end
        validated += (target.model_id,)
        if consensus is None:
            consensus = review.ordered_evidence
        elif consensus != review.ordered_evidence:
            return MultiReviewResult(MultiReviewStatus.DISAGREEMENT, attempted, validated)
    return MultiReviewResult(MultiReviewStatus.COMPLETED, attempted, validated, consensus or ())
