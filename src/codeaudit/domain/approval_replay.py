"""Non-authorizing replay claim contract for a trusted approval ledger."""
from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Protocol

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def valid_claim(digest: object, now: object) -> bool:
    """The key is the exact approved manifest digest, not a candidate ID."""
    return (type(digest) is str and _DIGEST.fullmatch(digest) is not None
            and type(now) is int and 0 <= now <= 253402300799)


class ReplayClaimStatus(Enum):
    RECORDED = "recorded"
    ALREADY_CLAIMED = "already-claimed"
    UNAVAILABLE = "ledger-unavailable"
    APPROVAL_UNMATCHED = "approval-unmatched"


class ReplayLedger(Protocol):
    def claim(self, digest: str, *, now: int) -> ReplayClaimStatus:
        """Record the digest once, returning success only after durable commit."""
        ...


@dataclass(frozen=True)
class ApprovalClaimAssessment:
    """A claim is bookkeeping, never permission to execute audited code."""

    status: ReplayClaimStatus
    execution_authorized: bool = field(default=False, init=False)
    runtime_verified: bool = field(default=False, init=False)
    quality_gate_passed: bool = field(default=False, init=False)
