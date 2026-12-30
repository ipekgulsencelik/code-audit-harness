"""Live metadata CAS and permissions, not actual physical fencing."""
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
from threading import Barrier
import unittest
from unittest.mock import Mock

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from codeaudit.application.fence_hold import FenceHoldMonitor
from codeaudit.domain.fence_evidence import FenceObservation, FencePlan
from codeaudit.domain.fence_hold import FenceHoldSnapshot
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.infrastructure.postgres_connection import PostgresConnectionConfig, connect_postgres
from codeaudit.infrastructure.postgres_fence_hold import (
    PostgresFenceHoldPublisher, PostgresFenceHoldReader, fence_plan_pin,
)
from codeaudit.infrastructure.postgres_replay_authority import ReservationConnection
from codeaudit.infrastructure.signed_fence_evidence import (
    SignedFenceEvidence, SignedFenceVerifier, fence_evidence_message,
)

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


def composed_plan() -> FencePlan:
    return replace(fixture_plan(), resource_pin="sha256:" + "1" * 64,
                   hold_id="sha256:" + "2" * 64)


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

    def assert_history(self, expected: tuple[str, ...], *, plan: FencePlan | None = None) -> None:
        connection = self.reader_connection()
        try:
            cursor = connection.cursor()
            try:
                cursor.execute(
                    "SELECT count(*)::text, min(revision)::text, max(revision)::text "
                    "FROM codeaudit_fence.hold_snapshots WHERE namespace = %s AND hold_id = %s",
                    (self.namespace, (self.plan if plan is None else plan).hold_id),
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


    def test_composed_hold_evidence_detects_intervening_revision(self) -> None:
        plan = composed_plan()
        initial = FenceHoldSnapshot(plan, 1, True, True, True, True)
        changed = replace(initial, revision=2, write_access_revoked=False)
        restored = replace(initial, revision=3)
        observation = FenceObservation(plan, True, True, True, 100, 110)
        controller_key = Ed25519PrivateKey.generate()
        witness_key = Ed25519PrivateKey.generate()
        clock = Mock()
        clock.read.return_value = TrustedTimeWindow(104, 105)
        events: list[str] = []

        def signed(challenge: bytes, role: str, key: Ed25519PrivateKey) -> SignedFenceEvidence:
            report = SignedFenceEvidence(observation, bytes(64))
            return replace(report, signature=key.sign(
                fence_evidence_message(report, role=role, challenge=challenge),
            ))

        def controller(challenge: bytes) -> SignedFenceEvidence:
            return signed(challenge, "controller", controller_key)

        def witness(challenge: bytes) -> SignedFenceEvidence:
            return signed(challenge, "witness", witness_key)

        def changing_witness(challenge: bytes) -> SignedFenceEvidence:
            # Both commits occur inside the signed verification, not before it.
            if self.publisher.append(initial, changed):
                events.append("changed")
            if self.publisher.append(changed, restored):
                events.append("restored")
            return witness(challenge)

        def verifier(exchange: Callable[[bytes], SignedFenceEvidence]) -> SignedFenceVerifier:
            return SignedFenceVerifier(
                controller_key=controller_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
                witness_key=witness_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
                clock=clock, controller=controller, witness=exchange,
            )

        self.assertEqual(self.reader.read(plan), initial)
        matched = FenceHoldMonitor(self.reader, verifier(witness)).assess(plan)
        self.assertTrue(matched.evidence_matched)
        self.assertEqual(matched.reason, "fence-hold-evidence-only")
        denied = FenceHoldMonitor(self.reader, verifier(changing_witness)).assess(plan)
        self.assertEqual(events, ["changed", "restored"])
        self.assertFalse(denied.evidence_matched)
        self.assertEqual(denied.reason, "fence-hold-changed")
        for result in (matched, denied):
            self.assertFalse(result.execution_authorized)
            self.assertFalse(result.promotion_authorized)
            self.assertFalse(result.admission_authorized)
        self.assertEqual(self.reader.read(plan), restored)
        self.assert_history(("3", "1", "3"), plan=plan)

    def test_composed_hold_history_after_recovery(self) -> None:
        plan = composed_plan()
        restored = FenceHoldSnapshot(plan, 3, True, True, True, True)
        self.assertEqual(self.reader.read(plan), restored)
        self.assert_history(("3", "1", "3"), plan=plan)


if __name__ == "__main__":
    unittest.main()
