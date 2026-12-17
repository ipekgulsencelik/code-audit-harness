"""Read published fence metadata; not an external isolation controller."""
from collections.abc import Callable
from dataclasses import asdict
import hashlib
import json

from ..domain.fence_evidence import FencePlan
from ..domain.fence_hold import FenceHoldSnapshot
from ..domain.writer_epoch import valid_digest
from .postgres_replay_authority import ReservationConnection

_CURRENT = (
    "SELECT namespace, hold_id, resource_pin, plan_pin, revision::text, "
    "active::text, power_off::text, restart_inhibited::text, write_access_revoked::text "
    "FROM codeaudit_fence.hold_snapshots WHERE namespace = %s AND hold_id = %s "
    "AND NOT pg_catalog.pg_is_in_recovery() ORDER BY revision DESC LIMIT 1"
)


def fence_plan_pin(plan: FencePlan) -> str:
    """Versioned digest of both full records and the resource/hold identities."""
    if type(plan) is not FencePlan:
        raise ValueError("Invalid fence plan.")
    payload = json.dumps(
        asdict(plan), sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    return "sha256:" + hashlib.sha256(b"codeaudit:fence-plan:v1\x00" + payload).hexdigest()


def _decode(row: tuple[str, ...] | None, plan: FencePlan) -> FenceHoldSnapshot | None:
    if type(row) is not tuple or len(row) != 9 or any(type(v) is not str for v in row):
        return None
    if row[:4] != (plan.previous.topology.namespace, plan.hold_id,
                   plan.resource_pin, fence_plan_pin(plan)):
        return None
    revision = int(row[4])
    if str(revision) != row[4] or any(v not in ("true", "false") for v in row[5:]):
        return None
    return FenceHoldSnapshot(
        plan, revision, row[5] == "true", row[6] == "true",
        row[7] == "true", row[8] == "true",
    )


class PostgresFenceHoldReader:
    """Read current published metadata from a pinned primary and namespace.

    The protected external publisher must record every relevant state change
    with increasing, never-reused revisions. A primary read of this table
    does not prove the provider's current physical state or linearizability
    across provider and database. This adapter alone is NOT a production
    FenceHoldReader satisfying the external enforcement contract.
    The connection factory must authenticate the database and bound I/O;
    server statement timeouts are not end-to-end network deadlines.
    """

    def __init__(
        self, connect: Callable[[], ReservationConnection], *, namespace: str,
    ) -> None:
        if not valid_digest(namespace):
            raise ValueError("Invalid provisioned fence namespace.")
        self._connect = connect
        self._namespace = namespace

    def read(self, expected: FencePlan) -> FenceHoldSnapshot | None:
        if (type(expected) is not FencePlan
                or expected.previous.topology.namespace != self._namespace):
            return None
        try:
            connection = self._connect()
            try:
                if connection.autocommit is not False:
                    return None
                try:
                    cursor = connection.cursor()
                    try:
                        cursor.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY")
                        cursor.execute("SET LOCAL search_path = pg_catalog, pg_temp")
                        cursor.execute("SET LOCAL statement_timeout = '3000ms'")
                        cursor.execute("SET LOCAL lock_timeout = '1000ms'")
                        cursor.execute(_CURRENT, (self._namespace, expected.hold_id))
                        return _decode(cursor.fetchone(), expected)
                    finally:
                        cursor.close()
                finally:
                    connection.rollback()
            finally:
                connection.close()
        except Exception:
            return None
