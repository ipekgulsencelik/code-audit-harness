"""Persistent manifest claims for an independently provisioned SQLite database.

Only a trusted worker may select the database path and call this adapter
after signature and approval matching. A claim is not execution permission.
"""
from pathlib import Path
import re
import sqlite3

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def claim_manifest(database: Path, digest: str) -> bool:
    """Return true only after a new claim is committed; errors deny the claim.

    The database and its parent directory must be provisioned and protected
    by the trusted deployment. Never use a target-controlled path or database.
    No creation, deletion, retry or expiry of claims is performed here.
    """
    if (not isinstance(database, Path) or not database.is_absolute()
            or type(digest) is not str or _DIGEST.fullmatch(digest) is None):
        return False
    try:
        connection = sqlite3.connect(database.as_uri() + "?mode=rw",
                                     uri=True, timeout=1.0)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            with connection:
                cursor = connection.execute(
                    "INSERT INTO manifest_claims (digest) VALUES (?) "
                    "ON CONFLICT(digest) DO NOTHING", (digest,))
                inserted = cursor.rowcount == 1
            return inserted
        finally:
            connection.close()
    except (sqlite3.Error, OSError, ValueError):
        return False
