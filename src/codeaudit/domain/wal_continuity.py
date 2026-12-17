"""Bounded WAL coordinates and checkpoint identities, not live database proof."""
from dataclasses import dataclass
import hashlib
import re

from .writer_epoch import WriterEpochRecord, valid_digest

_MAX_UINT64 = 2**64 - 1
_MAX_TIMELINE = 2**32 - 1
_LSN = re.compile(r"[0-9A-F]{1,8}/[0-9A-F]{1,8}")


def parse_lsn(value: str) -> int:
    """Parse bounded PostgreSQL hexadecimal WAL coordinates."""
    if type(value) is not str or _LSN.fullmatch(value) is None:
        raise ValueError("Invalid WAL position.")
    high, low = value.split("/")
    return (int(high, 16) << 32) | int(low, 16)


def _position(value: object) -> bool:
    return type(value) is int and 0 < value <= _MAX_UINT64


def _timeline(value: object) -> bool:
    return type(value) is int and 1 <= value <= _MAX_TIMELINE


@dataclass(frozen=True)
class WalCheckpoint:
    """Checkpoint of a quiesced, independently reconciled claim inventory."""

    system_identifier: int
    timeline: int
    flush_lsn: int
    claims_digest: str

    def __post_init__(self) -> None:
        if (not _position(self.system_identifier) or not _timeline(self.timeline)
                or not _position(self.flush_lsn) or not valid_digest(self.claims_digest)):
            raise ValueError("Invalid WAL checkpoint.")

    def digest(self) -> str:
        """Versioned identity; not evidence that the claimed bytes exist."""
        body = (
            f"codeaudit:wal-checkpoint:v1:{self.system_identifier}:"
            f"{self.timeline}:{self.flush_lsn}:{self.claims_digest}"
        ).encode("ascii")
        return "sha256:" + hashlib.sha256(body).hexdigest()


@dataclass(frozen=True)
class WalRecoveryObservation:
    """Reported direct fork and durability coordinates for a single transition."""

    previous: WriterEpochRecord
    proposed: WriterEpochRecord
    system_identifier: int
    parent_timeline: int
    child_timeline: int
    fork_lsn: int
    candidate_replay_lsn: int
    primary_flush_lsn: int
    standby_flush_lsn: int
    claims_digest: str

    def __post_init__(self) -> None:
        if type(self.previous) is not WriterEpochRecord or type(self.proposed) is not WriterEpochRecord:
            raise ValueError("Invalid recovery records.")
        if not _timeline(self.parent_timeline) or not _timeline(self.child_timeline):
            raise ValueError("Invalid observed timeline.")
        if not all(_position(value) for value in (
            self.system_identifier, self.fork_lsn, self.candidate_replay_lsn,
            self.primary_flush_lsn, self.standby_flush_lsn,
        )):
            raise ValueError("Invalid observed WAL position.")
        if not valid_digest(self.claims_digest):
            raise ValueError("Invalid observed claims digest.")


@dataclass(frozen=True)
class WalNodeSample:
    """Advisory local observation; checkpoint and receiver timelines may differ.

    Receiver timeline describes received WAL, not the replay timeline.
    The sample is not an atomic commit receipt or a recovery proof.
    """

    system_identifier: int
    checkpoint_timeline: int
    in_recovery: bool
    flush_lsn: int
    receiver_timeline: int | None = None
    replay_lsn: int | None = None

    def __post_init__(self) -> None:
        if (not _position(self.system_identifier)
                or not _timeline(self.checkpoint_timeline)
                or type(self.in_recovery) is not bool
                or not _position(self.flush_lsn)):
            raise ValueError("Invalid WAL node sample.")
        if self.in_recovery:
            if not _timeline(self.receiver_timeline) or not _position(self.replay_lsn):
                raise ValueError("Invalid standby coordinates.")
        elif self.receiver_timeline is not None or self.replay_lsn is not None:
            raise ValueError("Unexpected standby coordinates.")
