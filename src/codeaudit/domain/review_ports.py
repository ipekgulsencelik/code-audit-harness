"""Narrow provider and raw response contracts for advisory-only review."""
from typing import Protocol

from .review_evidence import ReviewRequest

MAX_REVIEW_RESPONSE_BYTES = 8192


class ReviewProvider(Protocol):
    """Trusted, injected collaborator; receives only locally minimized evidence.

    No implementation is registered by the harness. A live implementation
    would need independent egress approval, timeout and streaming size limits.
    """
    def review(self, request: ReviewRequest) -> bytes:
        """Return raw JSON response bytes or raise on failure."""
        ...


class TimedReviewProvider(Protocol):
    """Trusted adapter that must honor its supplied transport time budget."""
    def review(self, request: ReviewRequest, *, timeout_ms: int) -> bytes:
        """Return bounded raw JSON bytes or raise on transport failure."""
        ...


def require_review_response_bytes(raw: object) -> bytes:
    """Reject incorrect types, empty responses and oversized raw data."""
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_REVIEW_RESPONSE_BYTES:
        raise ValueError("Invalid review response size or type.")
    return raw
