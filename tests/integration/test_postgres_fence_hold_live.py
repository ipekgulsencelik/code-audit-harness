"""Live metadata CAS and permissions, not actual physical fencing."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
from threading import Barrier
import unittest

import psycopg

from codeaudit.domain.fence_evidence import FencePlan
from codeaudit.domain.fence_hold import FenceHoldSnapshot
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.infrastructure.postgres_connection import PostgresConnectionConfig, connect_postgres
from codeaudit.infrastructure.postgres_fence_hold import (
    PostgresFenceHoldPublisher, PostgresFenceHoldReader, fence_plan_pin,
)
from codeaudit.infrastructure.postgres_replay_authority import ReservationConnection

_ADVANCE = (
    "SELECT * FROM codeaudit_fence.advance("
    "%s::text, %s::text, %s::text, %s::text, %s::bigint, "
    "%s::boolean, %s::boolean, %s::boolean, %s::boolean, %s::bigint, "
    "%s::boolean, %s::boolean, %s::boolean, %s::boolean)"
)


def fixture_plan() -> FencePlan:
    namespace = "sha256:" + "a" * 64
    previous = WriterEpochRecord(
        WriterEpoch(namespace, 1, 1, "node-a", "node-b"), "sha256:" + "b" * 64,
    )
    proposed = WriterEpochRecord(
        WriterEpoch(namespace, 2, 2, "node-b", "node-c"), "sha256:" + "c" * 64,
    )
    return FencePlan(previous, proposed, "sha256:" + "d" * 64, "sha256:" + "e" * 64)


class FenceHoldLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable fixture required")
        self.plan = fixture_plan()
        self.namespace = self.plan.previous.topology.namespace
        self.initial = FenceHoldSnapshot(self.plan, 1, True, True, True, True)
        self.second = replace(self.initial, revision=2, power_off=False)
        self.competing = replace(self.initial, revision=2, restart_inhibited=False)
        self.released = FenceHoldSnapshot(self.plan, 3, False, False, False, False)
        self.reader = PostgresFenceHoldReader(self.reader_connection, namespace=self.namespace)
        self.publisher = PostgresFenceHoldPublisher(
            self.publisher_connection, namespace=self.namespace,
        )

    def connect(self, role: str, env_name: str) -> ReservationConnection:
        return connect_postgres(
            PostgresConnectionConfig(
                "localhost", 55434, "codeaudit_fence_test", role,
                Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
            ),
            password=os.environ[env_name],
        )

    def reader_connection(self) -> ReservationConnection:
        return self.connect("codeaudit_fence_reader", "CODEAUDIT_FENCE_READER_PASSWORD")

    def publisher_connection(self) -> ReservationConnection:
        return self.connect("codeaudit_fence_publisher", "CODEAUDIT_FENCE_PUBLISHER_PASSWORD")

    def deny_statement(self, connection: ReservationConnection, statement: str) -> None:
        cursor = connection.cursor()
        try:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                cursor.execute(statement)
        finally:
            cursor.close()
            connection.rollback()

    def raw_append(
        self, previous: FenceHoldSnapshot, proposed: FenceHoldSnapshot,
        *, isolation: str = "read committed",
    ) -> tuple[str, ...] | None:
        plan = previous.plan
        params = (
            self.namespace, plan.hold_id, plan.resource_pin, fence_plan_pin(plan),
            str(previous.revision), *("true" if flag else "false" for flag in previous.controls()),
            str(proposed.revision), *("true" if flag else "false" for flag in proposed.controls()),
        )
        connection = self.publisher_connection()
        try:
            cursor = connection.cursor()
            try:
                if isolation == "repeatable read":
                    cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                else:
                    cursor.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                cursor.execute("SET LOCAL statement_timeout = '3000ms'")
                cursor.execute("SET LOCAL lock_timeout = '1000ms'")
                cursor.execute(_ADVANCE, params)
                return cursor.fetchone()
            finally:
                cursor.close()
                # Even unexpected success in a negative test must not persist.
                connection.rollback()
        finally:
            connection.close()

    def assert_history(self, expected: tuple[str, ...]) -> None:
        connection = self.reader_connection()
        try:
            cursor = connection.cursor()
            try:
                cursor.execute(
                    "SELECT count(*)::text, min(revision)::text, max(revision)::text "
                    "FROM codeaudit_fence.hold_snapshots WHERE namespace = %s AND hold_id = %s",
                    (self.namespace, self.plan.hold_id),
                )
                self.assertEqual(cursor.fetchone(), expected)
            finally:
                cursor.close()
                connection.rollback()
        finally:
            connection.close()

    def test_privileges(self) -> None:
        self.assertEqual(self.reader.read(self.plan), self.initial)
        for connect in (self.reader_connection, self.publisher_connection):
            connection = connect()
            try:
                for statement in (
                    "DELETE FROM codeaudit_fence.hold_snapshots",
                    "UPDATE codeaudit_fence.hold_snapshots SET active = false",
                    "INSERT INTO codeaudit_fence.hold_snapshots DEFAULT VALUES",
                    "TRUNCATE TABLE codeaudit_fence.hold_snapshots",
                ):
                    with self.subTest(role=connect.__name__, statement=statement):
                        self.deny_statement(connection, statement)
            finally:
                connection.close()
        connection = self.publisher_connection()
        try:
            self.deny_statement(connection, "SELECT * FROM codeaudit_fence.hold_snapshots")
        finally:
            connection.close()
        connection = self.reader_connection()
        try:
            self.deny_statement(connection, (
                "SELECT * FROM codeaudit_fence.advance("
                "NULL::text, NULL::text, NULL::text, NULL::text, NULL::bigint, "
                "NULL::boolean, NULL::boolean, NULL::boolean, NULL::boolean, "
                "NULL::bigint, NULL::boolean, NULL::boolean, NULL::boolean, NULL::boolean)"
            ))
        finally:
            connection.close()
        self.assert_history(("1", "1", "1"))

    def test_exact_predecessor_and_concurrent_successors(self) -> None:
        self.assertEqual(self.reader.read(self.plan), self.initial)
        for previous in (
            replace(self.initial, power_off=False),
            replace(self.initial, revision=2),
            replace(self.initial, plan=replace(self.plan, resource_pin="sha256:" + "f" * 64)),
            replace(self.initial, plan=replace(self.plan, proposed=replace(
                self.plan.proposed, checkpoint="sha256:" + "f" * 64,
            ))),
        ):
            with self.subTest(previous=previous):
                self.assertIsNone(self.raw_append(previous, self.second))
        self.assertIsNone(self.raw_append(self.initial, replace(self.second, revision=3)))
        self.assertIsNone(self.raw_append(self.initial, self.second, isolation="repeatable read"))
        self.assert_history(("1", "1", "1"))
        start = Barrier(8, timeout=10)

        def advance(index: int) -> tuple[bool, FenceHoldSnapshot]:
            proposed = self.second if index % 2 == 0 else self.competing
            start.wait()
            return self.publisher.append(self.initial, proposed), proposed

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(advance, range(8)))
        winners = [snapshot for success, snapshot in results if success]
        self.assertEqual(len(winners), 1)
        self.assertEqual(self.reader.read(self.plan), winners[0])
        self.assert_history(("2", "1", "2"))
        self.assertFalse(self.publisher.append(self.initial, self.second))
        self.assertIsNone(self.raw_append(self.initial, self.competing))
        self.assertTrue(self.publisher.append(winners[0], self.released))
        self.assertEqual(self.reader.read(self.plan), self.released)
        self.assert_history(("3", "1", "3"))

    def test_terminal_hold(self) -> None:
        self.assertEqual(self.reader.read(self.plan), self.released)
        reactivated = replace(self.initial, revision=4)
        self.assertFalse(self.publisher.append(self.released, reactivated))
        self.assertIsNone(self.raw_append(self.released, reactivated))
        self.assertIsNone(self.raw_append(replace(self.released, active=True), reactivated))
        self.assertEqual(self.reader.read(self.plan), self.released)
        self.assert_history(("3", "1", "3"))

    def test_during_outage(self) -> None:
        self.assertIsNone(self.reader.read(self.plan))
        self.assertFalse(self.publisher.append(self.initial, self.second))

    def test_after_recovery(self) -> None:
        self.assertEqual(self.reader.read(self.plan), self.released)
        self.assert_history(("3", "1", "3"))
        self.assertFalse(self.publisher.append(self.initial, self.second))
        self.assertIsNone(self.raw_append(self.released, replace(self.initial, revision=4)))
        self.assertEqual(self.reader.read(self.plan), self.released)


if __name__ == "__main__":
    unittest.main()
