"""Live writer metadata CAS and crash recovery in a disposable cluster."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
from threading import Barrier
import unittest

import psycopg

from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.infrastructure.postgres_connection import PostgresConnectionConfig, connect_postgres
from codeaudit.infrastructure.postgres_replay_authority import ReservationConnection
from codeaudit.infrastructure.postgres_writer_epoch import (
    PostgresWriterEpochPublisher, PostgresWriterEpochReader,
)


class WriterEpochLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable fixture required")
        self.namespace = "sha256:" + "a" * 64
        self.initial = WriterEpochRecord(
            WriterEpoch(self.namespace, 1, 1, "node-a", "node-b"), "sha256:" + "b" * 64,
        )
        self.second = WriterEpochRecord(
            WriterEpoch(self.namespace, 2, 2, "node-b", "node-c"), "sha256:" + "c" * 64,
        )
        self.competing = WriterEpochRecord(
            WriterEpoch(self.namespace, 2, 3, "node-b", "node-d"), "sha256:" + "d" * 64,
        )
        self.reader = PostgresWriterEpochReader(self.reader_connection, namespace=self.namespace)
        self.publisher = PostgresWriterEpochPublisher(
            self.publisher_connection, namespace=self.namespace,
        )

    def connect(self, role: str, env_name: str) -> ReservationConnection:
        return connect_postgres(
            PostgresConnectionConfig(
                "localhost", 55434, "codeaudit_writer_test", role,
                Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
            ),
            password=os.environ[env_name],
        )

    def reader_connection(self) -> ReservationConnection:
        return self.connect("codeaudit_writer_reader", "CODEAUDIT_WRITER_READER_PASSWORD")

    def publisher_connection(self) -> ReservationConnection:
        return self.connect("codeaudit_writer_publisher", "CODEAUDIT_WRITER_PUBLISHER_PASSWORD")

    def deny_statement(self, connection: ReservationConnection, statement: str) -> None:
        cursor = connection.cursor()
        try:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                cursor.execute(statement)
        finally:
            cursor.close()
            connection.rollback()

    def test_privileges(self) -> None:
        self.assertEqual(self.reader.current(), self.initial)
        for connect in (self.reader_connection, self.publisher_connection):
            connection = connect()
            try:
                for statement in (
                    "DELETE FROM codeaudit_writer.epochs",
                    "UPDATE codeaudit_writer.epochs SET epoch = epoch",
                    "INSERT INTO codeaudit_writer.epochs DEFAULT VALUES",
                    "TRUNCATE TABLE codeaudit_writer.epochs",
                ):
                    with self.subTest(role=connect.__name__, statement=statement):
                        self.deny_statement(connection, statement)
            finally:
                connection.close()
        connection = self.reader_connection()
        try:
            self.deny_statement(connection, (
                "SELECT * FROM codeaudit_writer.advance("
                "NULL::text, NULL::bigint, NULL::bigint, NULL::text, NULL::text, NULL::text, "
                "NULL::bigint, NULL::bigint, NULL::text, NULL::text, NULL::text)"
            ))
        finally:
            connection.close()
        self.assertEqual(self.reader.current(), self.initial)

    def test_predecessor_and_concurrent_successors(self) -> None:
        self.assertEqual(self.reader.current(), self.initial)
        for previous in (
            replace(self.initial, checkpoint="sha256:" + "e" * 64),
            replace(self.initial, topology=replace(self.initial.topology, timeline=2)),
            replace(self.initial, topology=replace(self.initial.topology, primary="node-z")),
        ):
            with self.subTest(previous=previous):
                self.assertFalse(self.publisher.append(previous, self.competing))
        self.assertEqual(self.reader.current(), self.initial)
        start = Barrier(8, timeout=10)

        def advance(index: int) -> tuple[bool, WriterEpochRecord]:
            proposed = self.second if index % 2 == 0 else self.competing
            start.wait()
            return self.publisher.append(self.initial, proposed), proposed

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(advance, range(8)))
        winners = [record for success, record in results if success]
        self.assertEqual(len(winners), 1)
        self.assertEqual(self.reader.current(), winners[0])
        self.assertFalse(self.publisher.append(self.initial, self.second))
        self.assertFalse(self.publisher.append(self.initial, self.competing))
        # Persist a deterministic third record so crash recovery checks the
        # exact committed checkpoint, independently of which contender won.
        winner = winners[0]
        third = WriterEpochRecord(
            WriterEpoch(self.namespace, 3, 4, winner.topology.standby, "node-e"),
            "sha256:" + "f" * 64,
        )
        self.assertTrue(self.publisher.append(winner, third))
        self.assertEqual(self.reader.current(), third)

    def test_during_outage(self) -> None:
        self.assertIsNone(self.reader.current())
        self.assertFalse(self.publisher.append(self.initial, self.second))

    def test_after_recovery(self) -> None:
        record = self.reader.current()
        if record is None:
            self.fail("Expected committed epoch after crash")
        self.assertEqual(record.topology.epoch, 3)
        self.assertEqual(record.topology.timeline, 4)
        self.assertIn(record.topology.primary, ("node-c", "node-d"))
        self.assertEqual(record.topology.standby, "node-e")
        self.assertEqual(record.checkpoint, "sha256:" + "f" * 64)
        self.assertFalse(self.publisher.append(self.initial, self.second))
        self.assertFalse(self.publisher.append(self.initial, self.competing))
        self.assertEqual(self.reader.current(), record)


if __name__ == "__main__":
    unittest.main()
