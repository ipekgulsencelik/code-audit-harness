"""Append-only PostgreSQL trust metadata; no runtime admission authority.

Connection factories are separately trusted for reader and publisher roles.
The authority database, primary fencing and restore policy are external.
"""
from collections.abc import Callable

from ..domain.trust_anchor import MAX_GENERATION, TrustAnchor
from .postgres_replay_authority import ReservationConnection, ReservationCursor

_CURRENT = (
    "SELECT digest, generation::text, not_before::text, expires_at::text "
    "FROM codeaudit_trust.generations ORDER BY generation DESC LIMIT 1"
)
_APPEND = (
    "INSERT INTO codeaudit_trust.generations "
    "(digest, generation, not_before, expires_at) "
    "SELECT %s, %s::bigint, %s::bigint, %s::bigint "
    "FROM codeaudit_trust.generations "
    "WHERE generation = %s::bigint AND digest = %s "
    "AND generation = (SELECT max(generation) FROM codeaudit_trust.generations) "
    "ON CONFLICT DO NOTHING RETURNING digest, generation::text"
)


def _configure(cursor: ReservationCursor) -> None:
    cursor.execute("SET LOCAL synchronous_commit = 'on'")
    cursor.execute("SET LOCAL statement_timeout = '3000ms'")
    cursor.execute("SET LOCAL lock_timeout = '1000ms'")


def _anchor(row: tuple[str, ...] | None) -> TrustAnchor | None:
    if type(row) is not tuple or len(row) != 4:
        return None
    if any(type(value) is not str for value in row):
        return None
    return TrustAnchor(row[0], int(row[1]), int(row[2]), int(row[3]))


class PostgresTrustReader:
    def __init__(self, connect: Callable[[], ReservationConnection]) -> None:
        self._connect = connect

    def current(self) -> TrustAnchor | None:
        """Read the latest generation; unavailable or invalid means no trust."""
        try:
            connection = self._connect()
            try:
                if connection.autocommit is not False:
                    return None
                try:
                    cursor = connection.cursor()
                    try:
                        _configure(cursor)
                        cursor.execute(_CURRENT)
                        return _anchor(cursor.fetchone())
                    finally:
                        cursor.close()
                finally:
                    connection.rollback()
            finally:
                connection.close()
        except Exception:
            return None


class PostgresTrustPublisher:
    def __init__(self, connect: Callable[[], ReservationConnection]) -> None:
        self._connect = connect

    def append(self, previous: TrustAnchor, proposed: TrustAnchor) -> bool:
        """Compare the previous generation and digest; append exactly one step.

        Uncertain commit is denied, never retried automatically. The trusted
        operator must reconcile with the authority before another rotation.
        """
        if (type(previous) is not TrustAnchor or type(proposed) is not TrustAnchor
                or previous.generation >= MAX_GENERATION
                or proposed.generation != previous.generation + 1
                or previous.digest == proposed.digest):
            return False
        try:
            connection = self._connect()
            try:
                if connection.autocommit is not False:
                    return False
                try:
                    cursor = connection.cursor()
                    try:
                        _configure(cursor)
                        cursor.execute(_APPEND, (
                            proposed.digest, str(proposed.generation),
                            str(proposed.not_before), str(proposed.expires_at),
                            str(previous.generation), previous.digest,
                        ))
                        row = cursor.fetchone()
                    finally:
                        cursor.close()
                    if type(row) is not tuple or row != (
                        proposed.digest, str(proposed.generation),
                    ):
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
            return False
