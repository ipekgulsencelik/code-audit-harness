"""Read-back contract for a persistent externally enforced fence hold."""
from dataclasses import dataclass
from typing import Protocol

from .fence_evidence import FencePlan
from .trust_anchor import MAX_GENERATION


@dataclass(frozen=True)
class FenceHoldSnapshot:
    """External control-plane state, not a command or authorization.

    A provider must supply a linearizable read of the exact hold and
    resource. Revision must advance on every relevant change, including
    release/reacquisition and changes to any isolation control. Revisions
    must never be reset or reused for that hold.
    """

    plan: FencePlan
    revision: int
    active: bool
    power_off: bool
    restart_inhibited: bool
    write_access_revoked: bool

    def __post_init__(self) -> None:
        if type(self.plan) is not FencePlan:
            raise ValueError("Invalid external fence plan.")
        if type(self.revision) is not int or not 1 <= self.revision <= MAX_GENERATION:
            raise ValueError("Invalid external fence revision.")
        if any(type(flag) is not bool for flag in self.controls()):
            raise ValueError("Invalid external fence control.")

    def controls(self) -> tuple[bool, bool, bool, bool]:
        return self.active, self.power_off, self.restart_inhibited, self.write_access_revoked


class FenceHoldReader(Protocol):
    """Read-only port for a protected, independently provisioned control plane.

    Implementations must bind the exact resource and hold, authenticate the
    provider, enforce bounded I/O, and obtain current state without cache or
    fallback. No acquire, release or power operation belongs to this port.
    """

    def read(self, expected: FencePlan) -> FenceHoldSnapshot | None:
        ...
