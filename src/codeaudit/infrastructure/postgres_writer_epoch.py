"""Append-only writer metadata, not a fencing or admission service."""
from collections.abc import Callable

from ..domain.trust_anchor import MAX_GENERATION
from ..domain.writer_epoch import WriterEpoch, WriterEpochRecord, valid_digest
from .postgres_replay_authority import ReservationConnection, ReservationCursor

_CURRENT = (
    "SELECT namespace, epoch::text, timeline::text, primary_id, standby_id, checkpoint "
    "FROM codeaudit_writer.epochs WHERE namespace = %s ORDER BY epoch DESC LIMIT 1"
)
_APPEND = (
    "SELECT namespace, epoch, timeline, primary_id, standby_id, checkpoint "
    "FROM codeaudit_writer.advance("
    "%s::text, %s::bigint, %s::bigint, %s::text, %s::text, %s::text, "
    "%s::bigint, %s::bigint, %s::text, %s::text, %s::text)"
)


def _fields(record: WriterEpochRecord) -> tuple[str, ...]:
    topology = record.topology
    return (topology.namespace, str(topology.epoch), str(topology.timeline),
            topology.primary, topology.standby, record.checkpoint)


def _decode(row: tuple[str, ...] | None) -> WriterEpochRecord | None:
    if type(row) is not tuple or len(row) != 6:
        return None
    if any(type(value) is not str for value in row):
        return None
    record = WriterEpochRecord(
        WriterEpoch(row[0], int(row[1]), int(row[2]), row[3], row[4]), row[5],
    )
    return record if _fields(record) == row else None


def _configure(cursor: ReservationCursor) -> None:
    cursor.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
    cursor.execute("SET LOCAL synchronous_commit = 'on'")
    cursor.execute("SET LOCAL statement_timeout = '3000ms'")
    cursor.execute("SET LOCAL lock_timeout = '1000ms'")


def _successor(old: WriterEpochRecord, new: WriterEpochRecord) -> bool:
    before, after = old.topology, new.topology
    return (before.namespace == after.namespace and before.epoch < MAX_GENERATION
            and after.epoch == before.epoch + 1 and after.timeline > before.timeline
            and after.primary == before.standby and after.standby != before.primary)


class PostgresWriterEpochReader:
    """Read only the independently provisioned namespace."""

    def __init__(self, connect: Callable[[], ReservationConnection], *, namespace: str) -> None:
        if not valid_digest(namespace):
            raise ValueError("Invalid provisioned namespace.")
        self._connect = connect
        self._namespace = namespace

    def current(self) -> WriterEpochRecord | None:
        try:
            connection = self._connect()
            try:
                if connection.autocommit is not False:
                    return None
                try:
                    cursor = connection.cursor()
                    try:
                        _configure(cursor)
                        cursor.execute(_CURRENT, (self._namespace,))
                        record = _decode(cursor.fetchone())
                        if record is None or record.topology.namespace != self._namespace:
                            return None
                        return record
                    finally:
                        cursor.close()
                finally:
                    connection.rollback()
            finally:
                connection.close()
        except Exception:
            return None


class PostgresWriterEpochPublisher:
    """Persist topology metadata only; never promote or authorize a writer."""

    def __init__(self, connect: Callable[[], ReservationConnection], *, namespace: str) -> None:
        if not valid_digest(namespace):
            raise ValueError("Invalid provisioned namespace.")
        self._connect = connect
        self._namespace = namespace

    def append(self, previous: WriterEpochRecord, proposed: WriterEpochRecord) -> bool:
        if type(previous) is not WriterEpochRecord or type(proposed) is not WriterEpochRecord:
            return False
        if previous.topology.namespace != self._namespace or not _successor(previous, proposed):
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
                        cursor.execute(_APPEND, _fields(previous) + _fields(proposed)[1:])
                        receipt = cursor.fetchone()
                    finally:
                        cursor.close()
                    if type(receipt) is not tuple or receipt != _fields(proposed):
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
