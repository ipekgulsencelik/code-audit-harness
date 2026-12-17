"""Collect local PostgreSQL WAL coordinates without granting authority."""
from collections.abc import Callable

from ..domain.wal_continuity import WalNodeSample, parse_lsn
from .postgres_replay_authority import ReservationConnection

_PRIMARY = (
    "SELECT s.system_identifier::text, c.timeline_id::text, "
    "pg_catalog.pg_current_wal_flush_lsn()::text, "
    "pg_catalog.pg_is_in_recovery()::text "
    "FROM pg_catalog.pg_control_system() AS s "
    "CROSS JOIN pg_catalog.pg_control_checkpoint() AS c "
    "WHERE NOT pg_catalog.pg_is_in_recovery()"
)
_STANDBY = (
    "SELECT s.system_identifier::text, c.timeline_id::text, "
    "w.flushed_lsn::text, pg_catalog.pg_is_in_recovery()::text, "
    "w.received_tli::text, pg_catalog.pg_last_wal_replay_lsn()::text "
    "FROM pg_catalog.pg_control_system() AS s "
    "CROSS JOIN pg_catalog.pg_control_checkpoint() AS c "
    "CROSS JOIN pg_catalog.pg_stat_wal_receiver AS w "
    "WHERE pg_catalog.pg_is_in_recovery() AND w.status = 'streaming'"
)


def _decode(row: tuple[str, ...] | None, *, standby: bool) -> WalNodeSample | None:
    if type(row) is not tuple or len(row) != (6 if standby else 4):
        return None
    if any(type(value) is not str for value in row):
        return None
    if row[3] != ("true" if standby else "false"):
        return None
    return WalNodeSample(
        int(row[0]), int(row[1]), standby, parse_lsn(row[2]),
        int(row[4]) if standby else None,
        parse_lsn(row[5]) if standby else None,
    )


class PostgresWalReader:
    """Read-only local sample, with independent endpoint/role configuration.

    The caller supplies a fresh TLS-authenticated monitor connection and
    pins the expected system identifier. Network deadlines, grants and
    endpoint identity are deployment responsibilities. Samples are not
    atomic, do not establish replication ancestry or completeness and
    must never be used alone to authorize admission or promotion.
    """

    def __init__(
        self, connect: Callable[[], ReservationConnection], *,
        system_identifier: int, standby: bool,
    ) -> None:
        if (type(system_identifier) is not int or not 1 <= system_identifier < 2**64
                or type(standby) is not bool):
            raise ValueError("Invalid expected WAL source.")
        self._connect = connect
        self._system_identifier = system_identifier
        self._standby = standby

    def read(self) -> WalNodeSample | None:
        """Deny missing, malformed, unexpected or unavailable observations."""
        try:
            connection = self._connect()
            try:
                if connection.autocommit is not False:
                    return None
                try:
                    cursor = connection.cursor()
                    try:
                        cursor.execute("SET TRANSACTION READ ONLY")
                        cursor.execute("SET LOCAL search_path = pg_catalog, pg_temp")
                        cursor.execute("SET LOCAL statement_timeout = '3000ms'")
                        cursor.execute("SET LOCAL lock_timeout = '1000ms'")
                        cursor.execute(_STANDBY if self._standby else _PRIMARY)
                        sample = _decode(cursor.fetchone(), standby=self._standby)
                        if sample is None or sample.system_identifier != self._system_identifier:
                            return None
                        return sample
                    finally:
                        cursor.close()
                finally:
                    connection.rollback()
            finally:
                connection.close()
        except Exception:
            return None
