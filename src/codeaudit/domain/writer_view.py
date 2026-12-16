"""Bounded writer observations; endpoint and report authenticity are external."""
from dataclasses import dataclass
import re

from .trust_anchor import MAX_TIME
from .wal_continuity import WalNodeSample
from .writer_epoch import WriterEpochRecord

_NODE = re.compile(r"[a-zA-Z0-9_-]{1,64}")
MAX_VIEW_VALIDITY_SECONDS = 10


@dataclass(frozen=True)
class WriterNodeObservation:
    """Reported node identity and local WAL sample, not a fencing receipt."""

    node: str
    sample: WalNodeSample

    def __post_init__(self) -> None:
        if (type(self.node) is not str or _NODE.fullmatch(self.node) is None
                or type(self.sample) is not WalNodeSample):
            raise ValueError("Invalid writer node observation.")


@dataclass(frozen=True)
class WriterView:
    """One observer's current authority record and two endpoint observations."""

    record: WriterEpochRecord
    primary: WriterNodeObservation
    standby: WriterNodeObservation
    not_before: int
    expires_at: int

    def __post_init__(self) -> None:
        if (type(self.record) is not WriterEpochRecord
                or type(self.primary) is not WriterNodeObservation
                or type(self.standby) is not WriterNodeObservation):
            raise ValueError("Invalid writer view.")
        if (type(self.not_before) is not int or type(self.expires_at) is not int
                or not 0 <= self.not_before < self.expires_at <= MAX_TIME
                or self.expires_at - self.not_before > MAX_VIEW_VALIDITY_SECONDS):
            raise ValueError("Invalid writer view validity.")
