"""Persistent manifest claims for a trusted local POSIX worker.

The deployment must protect the directory ancestry, database and sidecars
from hostile writers, including same-UID processes. These checks do not
provide a race-free hostile-host guarantee or rollback protection.
"""
import os
from pathlib import Path
import re
import sqlite3
import stat

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_SCHEMA = "CREATE TABLE manifest_claims (digest TEXT NOT NULL PRIMARY KEY)"
_EXPECTED = [
    ("table", "manifest_claims", "manifest_claims", _SCHEMA),
    ("index", "sqlite_autoindex_manifest_claims_1", "manifest_claims", None),
]


def _private_parent(database: Path) -> bool:
    if (os.name != "posix" or not isinstance(database, Path)
            or not database.is_absolute() or ".." in database.parts):
        return False
    parent = database.parent.lstat()
    return (stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
            and stat.S_IMODE(parent.st_mode) == 0o700)


def _private_database(database: Path) -> bool:
    if not _private_parent(database):
        return False
    info = database.lstat()
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)


def _connect(database: Path) -> sqlite3.Connection:
    return sqlite3.connect(database.as_uri() + "?mode=rw", uri=True, timeout=1.0)


def _configure(connection: sqlite3.Connection) -> bool:
    connection.execute("PRAGMA trusted_schema=OFF")
    connection.execute("PRAGMA synchronous=FULL")
    return (connection.execute("PRAGMA journal_mode").fetchone() == ("delete",)
            and connection.execute("PRAGMA synchronous").fetchone() == (2,)
            and connection.execute("PRAGMA trusted_schema").fetchone() == (0,))


def _schema_matches(connection: sqlite3.Connection) -> bool:
    rows = connection.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY name LIMIT 3"
    ).fetchall()
    return rows == _EXPECTED


def provision_ledger(database: Path) -> bool:
    """Create a fresh owner-only database; never replace an existing ledger.

    Requires a pre-existing owner-private directory in trusted ancestry.
    Any failure denies provisioning; a partial file is not removed or reused.
    """
    try:
        if not _private_parent(database):
            return False
        fd = os.open(database, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        if not _private_database(database):
            return False
        connection = _connect(database)
        try:
            if not _configure(connection):
                return False
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(_SCHEMA)
                if not _schema_matches(connection):
                    raise ValueError("Unexpected ledger schema.")
            return _private_database(database)
        finally:
            connection.close()
    except (sqlite3.Error, OSError, ValueError):
        return False


def claim_manifest(database: Path, digest: str) -> bool:
    """Commit a new claim only in a private, exact-schema existing ledger."""
    if type(digest) is not str or _DIGEST.fullmatch(digest) is None:
        return False
    try:
        if not _private_database(database):
            return False
        connection = _connect(database)
        try:
            if not _configure(connection):
                return False
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                if not _schema_matches(connection):
                    return False
                cursor = connection.execute(
                    "INSERT INTO manifest_claims (digest) VALUES (?) "
                    "ON CONFLICT(digest) DO NOTHING", (digest,))
                inserted = cursor.rowcount == 1
            return inserted and _private_database(database)
        finally:
            connection.close()
    except (sqlite3.Error, OSError, ValueError):
        return False
