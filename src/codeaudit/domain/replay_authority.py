"""Independent replay authority contract; no concrete storage or I/O."""
from typing import Protocol

from .trust_anchor import TrustAnchor
from .trusted_time import TrustedTimeWindow


class ReplayAuthority(Protocol):
    """Trusted service scoped to one deployment-wide manifest namespace.

    Implementations must atomically reserve each digest at most once,
    survive restarts, and remain independent of local ledger restoration.
    True means a new reservation has durably committed. False means denied.
    An ambiguous response must never be retried as a new authorization.
    """

    def reserve_once(self, digest: str) -> bool:
        """Irrevocably reserve a previously unused manifest digest."""
        ...


class BoundReplayAuthority(Protocol):
    """Atomic reservation against an exact current trust generation.

    This port is an alternative to ReplayAuthority, never a fallback or a
    parallel claim namespace. A confirmed claim is not execution authority.
    """

    def reserve(
        self, digest: str, *, anchor: TrustAnchor, window: TrustedTimeWindow,
    ) -> bool:
        """Reserve once against the current anchor and observed time window."""
        ...
