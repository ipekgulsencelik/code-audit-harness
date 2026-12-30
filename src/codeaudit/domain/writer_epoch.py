"""Immutable writer-epoch and recovery evidence contracts; no I/O."""
from dataclasses import dataclass
import re

from .trust_anchor import MAX_GENERATION

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_MAX_TIMELINE = 2**32 - 1


def valid_digest(value: object) -> bool:
    return type(value) is str and _DIGEST.fullmatch(value) is not None


@dataclass(frozen=True)
class WriterEpoch:
    """Identity of an independently provisioned replay writer topology."""

    namespace: str
    epoch: int
    timeline: int
    primary: str
    standby: str

    def __post_init__(self) -> None:
        if not valid_digest(self.namespace):
            raise ValueError("Invalid replay namespace.")
        if type(self.epoch) is not int or not 1 <= self.epoch <= MAX_GENERATION:
            raise ValueError("Invalid writer epoch.")
        if type(self.timeline) is not int or not 1 <= self.timeline <= _MAX_TIMELINE:
            raise ValueError("Invalid timeline.")
        if any(type(node) is not str or _ID.fullmatch(node) is None
               for node in (self.primary, self.standby)):
            raise ValueError("Invalid writer identity.")
        if self.primary == self.standby:
            raise ValueError("Primary and standby must differ.")


@dataclass(frozen=True)
class RecoveryObservation:
    """Reported evidence, not proof that an external fence was enforced."""

    previous: WriterEpoch
    proposed: WriterEpoch
    checkpoint: str
    admission_disabled: bool
    old_primary_fenced: bool
    claims_reconciled: bool
    ambiguous_claims_consumed: bool
    redundancy_restored: bool
    independent_failure_domains: bool

    def __post_init__(self) -> None:
        if type(self.previous) is not WriterEpoch or type(self.proposed) is not WriterEpoch:
            raise ValueError("Invalid recovery epochs.")
        if not valid_digest(self.checkpoint):
            raise ValueError("Invalid continuity checkpoint.")
        if any(type(flag) is not bool for flag in self.flags()):
            raise ValueError("Invalid recovery evidence flag.")

    def flags(self) -> tuple[bool, ...]:
        return (
            self.admission_disabled, self.old_primary_fenced,
            self.claims_reconciled, self.ambiguous_claims_consumed,
            self.redundancy_restored, self.independent_failure_domains,
        )


@dataclass(frozen=True)
class WriterEpochRecord:
    """Topology and independently reviewed continuity checkpoint identity."""

    topology: WriterEpoch
    checkpoint: str

    def __post_init__(self) -> None:
        if type(self.topology) is not WriterEpoch or not valid_digest(self.checkpoint):
            raise ValueError("Invalid writer epoch record.")
