"""PostgreSQL replay authority using an injected trusted connection factory.

The factory must return a fresh, authenticated, TLS-verified connection to
the independently provisioned primary with autocommit disabled. This module
does not configure credentials, network timeouts or failover durability.
"""
from collections.abc import Callable
import re
from typing import Protocol

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_INSERT = (
    "INSERT INTO codeaudit_replay.manifest_claims (digest) VALUES (%s) "
    "ON CONFLICT (digest) DO NOTHING RETURNING digest"
)


class ReservationCursor(Protocol):
    def execute(self, query: str, params: tuple[str, ...] = ()) -> object: ...
    def fetchone(self) -> tuple[str, ...] | None: ...
    def close(self) -> None: ...


class ReservationConnection(Protocol):
    @property
    def autocommit(self) -> bool: ...
    def cursor(self) -> ReservationCursor: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...
    def close(self) -> None: ...


class PostgresReplayAuthority:
    """Commit at most one reservation for each manifest digest."""

    def __init__(self, connect: Callable[[], ReservationConnection]) -> None:
        self._connect = connect

    def reserve_once(self, digest: str) -> bool:
        """Only acknowledge an exact returned digest after confirmed commit."""
        if type(digest) is not str or _DIGEST.fullmatch(digest) is None:
            return False
        try:
            connection = self._connect()
            try:
                if connection.autocommit is not False:
                    return False
                try:
                    cursor = connection.cursor()
                    try:
                        cursor.execute("SET LOCAL synchronous_commit = 'on'")
                        cursor.execute("SET LOCAL statement_timeout = '3000ms'")
                        cursor.execute("SET LOCAL lock_timeout = '1000ms'")
                        cursor.execute(_INSERT, (digest,))
                        row = cursor.fetchone()
                    finally:
                        cursor.close()
                    if type(row) is not tuple or row != (digest,):
                        connection.rollback()
                        return False
                    connection.commit()
                    return True
                except Exception:
                    connection.rollback()
                    return False
            finally:
                connection.close()
        except Exception:
            # Includes failed connect, rollback, close or ambiguous commit.
            # Do not retry, release a reservation or fall back to local storage.
            return False
