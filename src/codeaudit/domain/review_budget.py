"""Bounded local request policy for the offline multi-provider review."""
from dataclasses import dataclass

MAX_REVIEW_PROVIDERS = 4
MAX_REVIEW_TOTAL_MS = 120_000
MAX_REVIEW_CALL_MS = 30_000


@dataclass(frozen=True)
class ReviewBudget:
    """Trusted configuration, not provider-controlled data or egress approval."""
    max_calls: int
    total_ms: int
    per_call_ms: int

    def __post_init__(self) -> None:
        if type(self.max_calls) is not int or not 2 <= self.max_calls <= MAX_REVIEW_PROVIDERS:
            raise ValueError("Invalid review call limit.")
        if type(self.total_ms) is not int or not 1 <= self.total_ms <= MAX_REVIEW_TOTAL_MS:
            raise ValueError("Invalid total review time budget.")
        if (type(self.per_call_ms) is not int
                or not 1 <= self.per_call_ms <= min(self.total_ms, MAX_REVIEW_CALL_MS)):
            raise ValueError("Invalid per-call review time budget.")
