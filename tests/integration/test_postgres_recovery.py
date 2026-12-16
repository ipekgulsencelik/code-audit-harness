"""Three ordered phases of disposable PostgreSQL crash-recovery verification.

Run each test individually from the fixture shell, never against production.
"""
import os
from pathlib import Path
import secrets
import unittest

import psycopg

from codeaudit.infrastructure.postgres_connection import (
    PostgresConnectionConfig,
    connect_postgres,
)
from codeaudit.infrastructure.postgres_replay_authority import (
    PostgresReplayAuthority, ReservationConnection,
)


class PostgresRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable PostgreSQL fixture required")
        self.password = os.environ["CODEAUDIT_POSTGRES_TEST_PASSWORD"]
        self.digest = os.environ["CODEAUDIT_POSTGRES_RECOVERY_DIGEST"]
        self.config = PostgresConnectionConfig(
            host="localhost", port=55432, database="codeaudit_replay_test",
            user="codeaudit_replay_worker",
            ca_certificate=Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
        )
        self.authority = PostgresReplayAuthority(self.connect)

    def connect(self) -> ReservationConnection:
        return connect_postgres(self.config, password=self.password)

    def test_before_crash(self) -> None:
        connection = self.connect()
        try:
            cursor = connection.cursor()
            try:
                cursor.execute("SHOW fsync")
                self.assertEqual(cursor.fetchone(), ("on",))
                cursor.execute("SHOW synchronous_commit")
                self.assertEqual(cursor.fetchone(), ("on",))
            finally:
                cursor.close()
        finally:
            connection.close()
        self.assertTrue(self.authority.reserve_once(self.digest))

    def test_during_outage(self) -> None:
        with self.assertRaises(psycopg.OperationalError):
            self.connect()
        self.assertFalse(self.authority.reserve_once(self.digest))

    def test_after_recovery(self) -> None:
        connection = self.connect()
        try:
            cursor = connection.cursor()
            try:
                cursor.execute(
                    "SELECT digest FROM codeaudit_replay.manifest_claims "
                    "WHERE digest = %s", (self.digest,),
                )
                self.assertEqual(cursor.fetchone(), (self.digest,))
            finally:
                cursor.close()
        finally:
            connection.close()
        self.assertFalse(self.authority.reserve_once(self.digest))
        # A live control distinguishes replay denial from an unavailable server.
        self.assertTrue(self.authority.reserve_once("sha256:" + secrets.token_hex(32)))


if __name__ == "__main__":
    unittest.main()
