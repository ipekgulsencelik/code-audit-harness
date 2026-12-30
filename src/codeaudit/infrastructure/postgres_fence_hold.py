"""Read published fence metadata; not an external isolation controller."""
from collections.abc import Callable
from dataclasses import asdict
import hashlib
import json

from ..domain.fence_evidence import FencePlan
from ..domain.fence_hold import FenceHoldSnapshot
from ..domain.trust_anchor import MAX_GENERATION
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


_PUBLISH = (
    "SELECT namespace, hold_id, resource_pin, plan_pin, revision, active, "
    "power_off, restart_inhibited, write_access_revoked "
    "FROM codeaudit_fence.advance("
    "%s::text, %s::text, %s::text, %s::text, %s::bigint, "
    "%s::boolean, %s::boolean, %s::boolean, %s::boolean, %s::bigint, "
    "%s::boolean, %s::boolean, %s::boolean, %s::boolean)"
)


def _control_fields(snapshot: FenceHoldSnapshot) -> tuple[str, ...]:
    return tuple("true" if flag else "false" for flag in snapshot.controls())


class PostgresFenceHoldPublisher:
    """Append reported metadata using exact predecessor comparison.

    Only a separately provisioned trusted metadata publisher may use this
    adapter. A released hold is terminal; a new hold needs reviewed
    bootstrap with a distinct identity. A false return may mean an
    ambiguous commit. No retry, actual isolation operation or release
    command is performed. Publication is not proof of provider freshness.
    """

    def __init__(
        self, connect: Callable[[], ReservationConnection], *, namespace: str,
    ) -> None:
        if not valid_digest(namespace):
            raise ValueError("Invalid provisioned fence namespace.")
        self._connect = connect
        self._namespace = namespace

    def append(self, previous: FenceHoldSnapshot, proposed: FenceHoldSnapshot) -> bool:
        if (type(previous) is not FenceHoldSnapshot or type(proposed) is not FenceHoldSnapshot
                or previous.plan != proposed.plan
                or previous.plan.previous.topology.namespace != self._namespace
                or not previous.active or previous.revision >= MAX_GENERATION
                or proposed.revision != previous.revision + 1):
            return False
        plan = previous.plan
        identity = (self._namespace, plan.hold_id, plan.resource_pin, fence_plan_pin(plan))
        params = (
            *identity, str(previous.revision), *_control_fields(previous),
            str(proposed.revision), *_control_fields(proposed),
        )
        try:
            connection = self._connect()
            try:
                if connection.autocommit is not False:
                    return False
                try:
                    cursor = connection.cursor()
                    try:
                        cursor.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                        cursor.execute("SET LOCAL search_path = pg_catalog, pg_temp")
                        cursor.execute("SET LOCAL synchronous_commit = 'on'")
                        cursor.execute("SET LOCAL statement_timeout = '3000ms'")
                        cursor.execute("SET LOCAL lock_timeout = '1000ms'")
                        cursor.execute(_PUBLISH, params)
                        receipt = _decode(cursor.fetchone(), plan)
                    finally:
                        cursor.close()
                    if receipt != proposed:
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
