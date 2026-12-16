"""Independent replay authority contract; no concrete storage or I/O."""
from typing import Protocol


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
