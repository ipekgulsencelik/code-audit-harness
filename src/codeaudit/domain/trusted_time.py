"""Trusted time contract, independent of candidate-controlled timestamps."""
from dataclasses import dataclass
from typing import Protocol

from .trust_anchor import MAX_TIME

MAX_UNCERTAINTY_SECONDS = 2


@dataclass(frozen=True)
class TrustedTimeWindow:
    """Inclusive bounds on the current UTC Unix second."""

    earliest: int
    latest: int

    def __post_init__(self) -> None:
        if (type(self.earliest) is not int or type(self.latest) is not int
                or not 0 <= self.earliest <= self.latest <= MAX_TIME
                or self.latest - self.earliest > MAX_UNCERTAINTY_SECONDS):
            raise ValueError("Invalid or uncertain trusted time.")

    def within(self, *, not_before: int, expires_at: int) -> bool:
        """Require the entire uncertainty interval inside half-open validity."""
        return (type(not_before) is int and type(expires_at) is int
                and 0 <= not_before < expires_at <= MAX_TIME
                and not_before <= self.earliest <= self.latest < expires_at)


class TrustedClock(Protocol):
    """Return a fresh authenticated current observation or no trustworthy time.

    A production implementation must authenticate its source, account for
    transmission delay and clock uncertainty, and reject replay. This port
    alone establishes none of these properties.
    """

    def read(self) -> TrustedTimeWindow | None:
        ...
