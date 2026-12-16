"""Read-only trust continuity boundary independent of snapshot and authority."""
from typing import Protocol

from .trust_anchor import TrustAnchor


class TrustAnchorSource(Protocol):
    """Return the current complete anchor, or no trustworthy result.

    A production witness must have independently protected storage, credentials,
    namespace and recovery policy. Its observations must not roll back with
    the authority. The protocol alone does not establish those properties.
    """

    def current(self) -> TrustAnchor | None:
        """Return the current anchor without stale-cache fallback."""
        ...


class TrustAnchorPublisher(Protocol):
    """Compare and append a successor with durable acknowledgement."""

    def append(self, previous: TrustAnchor, proposed: TrustAnchor) -> bool:
        """False includes ambiguity; never assume a failed append is absent."""
        ...
