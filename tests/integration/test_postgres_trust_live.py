"""Live trust authority tests against an explicitly disposable CI database."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import secrets
import unittest

import psycopg

from codeaudit.domain.trust_anchor import TrustAnchor
from codeaudit.infrastructure.postgres_connection import (
    PostgresConnectionConfig, connect_postgres,
)
from codeaudit.infrastructure.postgres_replay_authority import ReservationConnection
from codeaudit.infrastructure.postgres_trust_authority import (
    PostgresTrustPublisher, PostgresTrustReader,
)


class PostgresTrustLiveTests(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable PostgreSQL fixture required")
        self.reader = PostgresTrustReader(self.reader_connection)
        self.publisher = PostgresTrustPublisher(self.publisher_connection)

    def connection(self, role: str, password: str) -> ReservationConnection:
        config = PostgresConnectionConfig(
            "localhost", 55432, "codeaudit_trust_test", role,
            Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
        )
        return connect_postgres(config, password=password)

    def reader_connection(self) -> ReservationConnection:
        return self.connection(
            "codeaudit_trust_reader", os.environ["CODEAUDIT_TRUST_READER_PASSWORD"],
        )

    def publisher_connection(self) -> ReservationConnection:
        return self.connection(
            "codeaudit_trust_publisher", os.environ["CODEAUDIT_TRUST_PUBLISHER_PASSWORD"],
        )

    def current(self) -> TrustAnchor:
        result = self.reader.current()
        if result is None:
            self.fail("Expected current trust anchor")
        return result

    @staticmethod
    def successor(previous: TrustAnchor) -> TrustAnchor:
        return TrustAnchor(
            "sha256:" + secrets.token_hex(32), previous.generation + 1, 100, 300,
        )

    def test_current_and_rotation(self) -> None:
        previous = self.current()
        proposed = self.successor(previous)
        self.assertTrue(self.publisher.append(previous, proposed))
        self.assertEqual(self.current(), proposed)
        self.assertFalse(self.publisher.append(previous, self.successor(previous)))
        self.assertEqual(self.current(), proposed)

    def test_concurrent_publishers_single_winner(self) -> None:
        previous = self.current()
        candidates = [self.successor(previous) for _ in range(8)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(
                lambda anchor: self.publisher.append(previous, anchor), candidates,
            ))
        self.assertEqual(outcomes.count(True), 1)
        self.assertEqual(outcomes.count(False), 7)
        self.assertEqual(self.current(), candidates[outcomes.index(True)])

    def test_historical_digest_cannot_be_reused(self) -> None:
        previous = self.current()
        proposed = self.successor(previous)
        self.assertTrue(self.publisher.append(previous, proposed))
        recycled = TrustAnchor(previous.digest, proposed.generation + 1, 100, 300)
        self.assertFalse(self.publisher.append(proposed, recycled))
        self.assertEqual(self.current(), proposed)

    def assert_denied(self, connection: ReservationConnection, statements: tuple[str, ...]) -> None:
        try:
            for statement in statements:
                with self.subTest(statement=statement):
                    cursor = connection.cursor()
                    try:
                        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                            cursor.execute(statement)
                    finally:
                        cursor.close()
                        connection.rollback()
        finally:
            connection.close()

    def test_reader_cannot_publish_or_modify(self) -> None:
        previous = self.current()
        denied = PostgresTrustPublisher(self.reader_connection)
        self.assertFalse(denied.append(previous, self.successor(previous)))
        self.assert_denied(self.reader_connection(), (
            "INSERT INTO codeaudit_trust.generations SELECT * FROM codeaudit_trust.generations",
            "UPDATE codeaudit_trust.generations SET digest = digest",
            "DELETE FROM codeaudit_trust.generations",
            "TRUNCATE codeaudit_trust.generations",
            "DROP TABLE codeaudit_trust.generations",
        ))
        self.assertEqual(self.current(), previous)

    def test_publisher_cannot_mutate_history(self) -> None:
        previous = self.current()
        self.assert_denied(self.publisher_connection(), (
            "UPDATE codeaudit_trust.generations SET digest = digest",
            "DELETE FROM codeaudit_trust.generations",
            "TRUNCATE codeaudit_trust.generations",
            "DROP TABLE codeaudit_trust.generations",
            "CREATE TABLE codeaudit_trust.forbidden (id integer)",
        ))
        self.assertEqual(self.current(), previous)
        proposed = self.successor(previous)
        self.assertTrue(self.publisher.append(previous, proposed))
        self.assertEqual(self.current(), proposed)


    def test_publisher_direct_insert_denied(self) -> None:
        previous = self.current()
        self.assert_denied(self.publisher_connection(), (
            "INSERT INTO codeaudit_trust.generations "
            "(generation, digest, not_before, expires_at) "
            "SELECT max(generation) + 1, 'sha256:' || repeat('f', 64), 100, 300 "
            "FROM codeaudit_trust.generations",
        ))
        self.assertEqual(self.current(), previous)

    def test_reader_cannot_execute_rotation_function(self) -> None:
        previous = self.current()
        self.assert_denied(self.reader_connection(), (
            "SELECT * FROM codeaudit_trust.rotate(NULL::text, NULL::bigint, "
            "NULL::bigint, NULL::bigint, NULL::bigint, NULL::text)",
        ))
        self.assertEqual(self.current(), previous)

    def test_rotation_function_enforces_sequence_and_predecessor(self) -> None:
        previous = self.current()
        proposed = self.successor(previous)
        query = (
            "SELECT digest, generation FROM codeaudit_trust.rotate("
            "%s::text, %s::bigint, %s::bigint, %s::bigint, %s::bigint, %s::text)"
        )
        candidates = (
            (proposed.digest, str(proposed.generation + 1), "100", "300",
             str(previous.generation), previous.digest),
            (proposed.digest, str(proposed.generation), "100", "300",
             str(previous.generation), "sha256:" + secrets.token_hex(32)),
            (proposed.digest, str(proposed.generation), "300", "100",
             str(previous.generation), previous.digest),
            (proposed.digest, str(proposed.generation), "100", "300",
             "9223372036854775807", previous.digest),
        )
        connection = self.publisher_connection()
        try:
            for params in candidates:
                with self.subTest(params=params):
                    cursor = connection.cursor()
                    try:
                        cursor.execute(query, params)
                        self.assertIsNone(cursor.fetchone())
                    finally:
                        cursor.close()
                    connection.commit()
        finally:
            connection.close()
        self.assertEqual(self.current(), previous)
        self.assertTrue(self.publisher.append(previous, proposed))
        self.assertEqual(self.current(), proposed)


if __name__ == "__main__":
    unittest.main()
