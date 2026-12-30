"""Bounded PostgreSQL timeline history checks against an independent pin."""
import hashlib
import re

from .wal_continuity import parse_lsn
from .writer_epoch import valid_digest

_MAX_BYTES = 65536
_MAX_ENTRIES = 1024
_MAX_TIMELINE = 2**32 - 1
_ENTRY = re.compile(r"([1-9][0-9]{0,9})[ \t]+([0-9A-F]{1,8}/[0-9A-F]{1,8})(?:[ \t]+[^\r\n]*)?")


def _valid_timeline(value: object) -> bool:
    return type(value) is int and 1 <= value <= _MAX_TIMELINE


def history_digest(child: int, history: bytes) -> str:
    """Bind raw bytes to the child timeline; not a signature or trust source."""
    if (not _valid_timeline(child) or type(history) is not bytes
            or not 0 < len(history) <= _MAX_BYTES):
        raise ValueError("Invalid history input.")
    prefix = f"codeaudit:wal-history:v1:{child}:".encode("ascii")
    return "sha256:" + hashlib.sha256(prefix + history).hexdigest()


def _direct_fork(history: bytes, child: int) -> tuple[int, int] | None:
    """Validate bounded ASCII history and return its final ancestor and fork."""
    previous_timeline, previous_lsn = 0, 0
    count = 0
    for line in history.decode("ascii").split("\n"):
        if any(ord(char) < 32 and char != "\t" or ord(char) == 127 for char in line):
            return None
        line = line.strip(" \t")
        if not line or line.startswith("#"):
            continue
        match = _ENTRY.fullmatch(line)
        if match is None:
            return None
        timeline, lsn = int(match[1]), parse_lsn(match[2])
        count += 1
        if (count > _MAX_ENTRIES or not previous_timeline < timeline < child
                or lsn == 0 or lsn < previous_lsn):
            return None
        previous_timeline, previous_lsn = timeline, lsn
    return (previous_timeline, previous_lsn) if count else None


def matches_pinned_direct_fork(
    history: bytes, *, pin: str, parent: int, child: int, fork_lsn: int,
) -> bool:
    """Check exact independently pinned history bytes, never grant authority.

    The caller must obtain the pin from a separately protected source.
    A match is not evidence of physical fencing, actual WAL contents or
    durability, and cannot authorize promotion or execution.
    """
    if (not valid_digest(pin) or not _valid_timeline(parent)
            or not _valid_timeline(child) or parent >= child
            or type(fork_lsn) is not int or not 0 < fork_lsn < 2**64):
        return False
    try:
        if history_digest(child, history) != pin:
            return False
        return _direct_fork(history, child) == (parent, fork_lsn)
    except (ValueError, UnicodeError):
        return False
