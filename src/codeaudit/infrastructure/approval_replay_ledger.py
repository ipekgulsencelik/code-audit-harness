"""Single-host, owner-private SQLite approval claim ledger.

Supply a protected local directory independently of the candidate. A missing
or damaged ledger is not automatically initialized; never restore an older
snapshot. No execution, DB backup, deletion, pruning or authorization API.
"""
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import stat
import sys

from ..domain.approval_replay import ReplayClaimStatus, valid_claim

_APP_ID = 0x43415231
_SCHEMA = ("CREATE TABLE claims_v1 (digest TEXT NOT NULL PRIMARY KEY, "
           "claimed_at INTEGER NOT NULL) WITHOUT ROWID")


class ReplayLedgerError(ValueError):
    """Missing or invalid trusted replay ledger."""


def _private_path(path: Path, *, directory: bool) -> None:
    info = path.lstat()
    kind_ok = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not kind_ok or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ReplayLedgerError("Expected an owner-private ledger path.")
    if not directory and info.st_nlink != 1:
        raise ReplayLedgerError("Unexpected ledger hard link.")


def _validate_location(path: Path) -> None:
    if sys.platform != "linux" or not path.is_absolute():
        raise ReplayLedgerError("A protected absolute Linux ledger path is required.")
    _private_path(path.parent, directory=True)


def _open_existing(path: Path) -> sqlite3.Connection:
    _validate_location(path)
    _private_path(path, directory=False)
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=1.0)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA synchronous=EXTRA")
        if db.execute("PRAGMA synchronous").fetchone() != (3,):
            raise ReplayLedgerError("Required SQLite synchronization is unavailable.")
        if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
            raise ReplayLedgerError("Unexpected replay ledger journal mode.")
        return db
    except (sqlite3.Error, ReplayLedgerError):
        db.close()
        raise


def _validate_schema(db: sqlite3.Connection) -> None:
    if (db.execute("PRAGMA application_id").fetchone() != (_APP_ID,)
            or db.execute("PRAGMA user_version").fetchone() != (1,)):
        raise ReplayLedgerError("Unrecognized replay ledger version.")
    rows = db.execute("SELECT type, name, sql FROM sqlite_schema ORDER BY name").fetchmany(2)
    if rows != [("table", "claims_v1", _SCHEMA)]:
        raise ReplayLedgerError("Unexpected replay ledger schema.")


class SQLiteReplayLedger:
    """Explicit provisioning and atomic, durable claims on one trusted host."""

    def __init__(self, path: Path):
        self.path = path

    def initialize(self) -> None:
        """Provision a new ledger only; do not overwrite an existing path."""
        try:
            _validate_location(self.path)
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
            with closing(_open_existing(self.path)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(_SCHEMA)
                # SQLite PRAGMA arguments are literals; the schema check verifies _APP_ID.
                db.execute("PRAGMA application_id=1128354353")
                db.execute("PRAGMA user_version=1")
                _validate_schema(db)
        except (OSError, sqlite3.Error, ValueError, TypeError, AttributeError):
            raise ReplayLedgerError("Cannot initialize a new trusted replay ledger.") from None

    def claim(self, digest: str, *, now: int) -> ReplayClaimStatus:
        if not valid_claim(digest, now):
            return ReplayClaimStatus.UNAVAILABLE
        try:
            with closing(_open_existing(self.path)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                _validate_schema(db)
                seen = db.execute("SELECT 1 FROM claims_v1 WHERE digest=?", (digest,)).fetchone()
                if seen is not None:
                    return ReplayClaimStatus.ALREADY_CLAIMED
                db.execute("INSERT INTO claims_v1 VALUES (?, ?)", (digest, now))
            return ReplayClaimStatus.RECORDED
        except (OSError, sqlite3.Error, ValueError, TypeError, AttributeError):
            return ReplayClaimStatus.UNAVAILABLE
