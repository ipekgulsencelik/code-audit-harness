"""Physical fence evidence contracts; no infrastructure operations."""
from dataclasses import dataclass

from .trust_anchor import MAX_GENERATION, MAX_TIME
from .writer_epoch import WriterEpochRecord, valid_digest

MAX_FENCE_VIEW_SECONDS = 10


@dataclass(frozen=True)
class FencePlan:
    """Externally pinned old resource, exact transition and unique hold identity."""

    previous: WriterEpochRecord
    proposed: WriterEpochRecord
    resource_pin: str
    hold_id: str

    def __post_init__(self) -> None:
        if type(self.previous) is not WriterEpochRecord or type(self.proposed) is not WriterEpochRecord:
            raise ValueError("Invalid fence records.")
        old, new = self.previous.topology, self.proposed.topology
        if not (
            old.namespace == new.namespace and old.epoch < MAX_GENERATION
            and new.epoch == old.epoch + 1 and new.timeline > old.timeline
            and new.primary == old.standby and new.standby != old.primary
        ):
            raise ValueError("Invalid fence transition.")
        if not valid_digest(self.resource_pin) or not valid_digest(self.hold_id):
            raise ValueError("Invalid fence resource or hold identity.")


@dataclass(frozen=True)
class FenceObservation:
    """Reported persistent isolation controls, not a physical fencing receipt."""

    plan: FencePlan
    power_off: bool
    restart_inhibited: bool
    write_access_revoked: bool
    not_before: int
    expires_at: int

    def __post_init__(self) -> None:
        if type(self.plan) is not FencePlan:
            raise ValueError("Invalid observed fence plan.")
        if any(type(flag) is not bool for flag in self.controls()):
            raise ValueError("Invalid fence control.")
        if (type(self.not_before) is not int or type(self.expires_at) is not int
                or not 0 <= self.not_before < self.expires_at <= MAX_TIME
                or self.expires_at - self.not_before > MAX_FENCE_VIEW_SECONDS):
            raise ValueError("Invalid fence observation validity.")

    def controls(self) -> tuple[bool, bool, bool]:
        return self.power_off, self.restart_inhibited, self.write_access_revoked
