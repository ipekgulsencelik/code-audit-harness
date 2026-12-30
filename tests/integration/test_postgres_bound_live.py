"""Live atomic reservation tests in a disposable unified database."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
import secrets
import unittest

import psycopg

from codeaudit.domain.trust_anchor import TrustAnchor
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.infrastructure.postgres_bound_reservation import PostgresBoundReservation
from codeaudit.infrastructure.postgres_connection import PostgresConnectionConfig, connect_postgres
from codeaudit.infrastructure.postgres_replay_authority import ReservationConnection
from codeaudit.infrastructure.postgres_trust_authority import PostgresTrustPublisher, PostgresTrustReader


class BoundReservationLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable fixture required")
        self.reader = PostgresTrustReader(self.reader_connection)
        self.publisher = PostgresTrustPublisher(self.publisher_connection)
        self.reservation = PostgresBoundReservation(self.worker_connection)
        self.window = TrustedTimeWindow(150, 151)

    def connect(self, role: str, secret: str) -> ReservationConnection:
        return connect_postgres(
            PostgresConnectionConfig("localhost", 55432, "codeaudit_bound_test", role,
                                     Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"])),
            password=os.environ[secret],
        )

    def reader_connection(self) -> ReservationConnection:
        return self.connect("codeaudit_trust_reader", "CODEAUDIT_TRUST_READER_PASSWORD")

    def publisher_connection(self) -> ReservationConnection:
        return self.connect("codeaudit_trust_publisher", "CODEAUDIT_TRUST_PUBLISHER_PASSWORD")

    def worker_connection(self) -> ReservationConnection:
        return self.connect("codeaudit_admission_worker", "CODEAUDIT_ADMISSION_PASSWORD")

    def current(self) -> TrustAnchor:
        anchor = self.reader.current()
        if anchor is None:
            self.fail("Expected current anchor")
        return anchor

    @staticmethod
    def digest() -> str:
        return "sha256:" + secrets.token_hex(32)

    def successor(self, anchor: TrustAnchor) -> TrustAnchor:
        return TrustAnchor(self.digest(), anchor.generation + 1, 100, 300)

    def test_exact_binding_and_duplicate(self) -> None:
        anchor = self.current()
        digest = self.digest()
        self.assertTrue(self.reservation.reserve(digest, anchor=anchor, window=self.window))
        self.assertFalse(self.reservation.reserve(digest, anchor=anchor, window=self.window))

    def test_concurrent_reservations_single_winner(self) -> None:
        anchor = self.current()
        digest = self.digest()
        def reserve(_: int) -> bool:
            return self.reservation.reserve(digest, anchor=anchor, window=self.window)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(reserve, range(8)))
        self.assertEqual(results.count(True), 1)

    def test_metadata_mismatch_does_not_consume(self) -> None:
        anchor = self.current()
        digest = self.digest()
        self.assertFalse(self.reservation.reserve(
            digest, anchor=replace(anchor, expires_at=299), window=self.window,
        ))
        self.assertTrue(self.reservation.reserve(digest, anchor=anchor, window=self.window))

    def test_rotation_rejects_old_generation_and_replay(self) -> None:
        old = self.current()
        digest = self.digest()
        self.assertTrue(self.reservation.reserve(digest, anchor=old, window=self.window))
        new = self.successor(old)
        self.assertTrue(self.publisher.append(old, new))
        fresh = self.digest()
        self.assertFalse(self.reservation.reserve(fresh, anchor=old, window=self.window))
        self.assertFalse(self.reservation.reserve(digest, anchor=new, window=self.window))
        self.assertTrue(self.reservation.reserve(fresh, anchor=new, window=self.window))

    def test_legacy_claim_is_not_reusable(self) -> None:
        self.assertFalse(self.reservation.reserve(
            "sha256:" + "d" * 64, anchor=self.current(), window=self.window,
        ))

    def test_worker_cannot_write_tables_directly(self) -> None:
        connection = self.worker_connection()
        try:
            for statement in (
                "INSERT INTO codeaudit_replay.manifest_claims VALUES ('invalid')",
                "DELETE FROM codeaudit_trust.admission_bindings",
                "UPDATE codeaudit_trust.generations SET expires_at = expires_at",
            ):
                cursor = connection.cursor()
                try:
                    with self.subTest(statement=statement), self.assertRaises(
                        psycopg.errors.InsufficientPrivilege,
                    ):
                        cursor.execute(statement)
                finally:
                    cursor.close()
                    connection.rollback()
        finally:
            connection.close()

    def test_uncommitted_rotation_blocks_reservation(self) -> None:
        old = self.current()
        new = self.successor(old)
        connection = self.publisher_connection()
        try:
            cursor = connection.cursor()
            try:
                cursor.execute(
                    "SELECT * FROM codeaudit_trust.rotate("
                    "%s::text, %s::bigint, %s::bigint, %s::bigint, %s::bigint, %s::text)",
                    (new.digest, str(new.generation), "100", "300",
                     str(old.generation), old.digest),
                )
                self.assertEqual(cursor.fetchone(), (new.digest, str(new.generation)))
            finally:
                cursor.close()
            digest = self.digest()
            self.assertFalse(self.reservation.reserve(digest, anchor=old, window=self.window))
            connection.commit()
            self.assertFalse(self.reservation.reserve(digest, anchor=old, window=self.window))
            self.assertTrue(self.reservation.reserve(digest, anchor=new, window=self.window))
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
