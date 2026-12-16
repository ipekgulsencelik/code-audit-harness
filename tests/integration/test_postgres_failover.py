"""Ordered tests for a two-instance disposable PostgreSQL fixture."""
from dataclasses import replace
import os
from pathlib import Path
import secrets
import unittest

import psycopg

from codeaudit.infrastructure.postgres_connection import (
    PostgresConnectionConfig, connect_postgres,
)
from codeaudit.infrastructure.postgres_replay_authority import PostgresReplayAuthority


class PostgresFailoverTests(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable PostgreSQL fixture required")
        self.password = os.environ["CODEAUDIT_POSTGRES_TEST_PASSWORD"]
        self.digest = os.environ["CODEAUDIT_POSTGRES_FAILOVER_DIGEST"]
        self.primary = PostgresConnectionConfig(
            "localhost", 55432, "codeaudit_replay_test",
            "codeaudit_replay_worker",
            Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
        )
        self.standby = replace(self.primary, port=55433)

    def authority(self, config: PostgresConnectionConfig) -> PostgresReplayAuthority:
        return PostgresReplayAuthority(
            lambda: connect_postgres(config, password=self.password)
        )

    def test_read_only_standby_rejected(self) -> None:
        with self.assertRaises(psycopg.OperationalError):
            connect_postgres(self.standby, password=self.password)

    def test_reserve_on_primary(self) -> None:
        authority = self.authority(self.primary)
        self.assertTrue(authority.reserve_once(self.digest))
        self.assertFalse(authority.reserve_once(self.digest))

    def test_stopped_primary_denied(self) -> None:
        with self.assertRaises(psycopg.OperationalError):
            connect_postgres(self.primary, password=self.password)
        self.assertFalse(self.authority(self.primary).reserve_once(self.digest))

    def test_promoted_standby_preserves_claim(self) -> None:
        connection = connect_postgres(self.standby, password=self.password)
        try:
            cursor = connection.cursor()
            try:
                cursor.execute("SELECT pg_is_in_recovery()")
                self.assertEqual(cursor.fetchone(), (False,))
                cursor.execute(
                    "SELECT digest FROM codeaudit_replay.manifest_claims "
                    "WHERE digest = %s", (self.digest,),
                )
                self.assertEqual(cursor.fetchone(), (self.digest,))
            finally:
                cursor.close()
        finally:
            connection.close()
        authority = self.authority(self.standby)
        self.assertFalse(authority.reserve_once(self.digest))
        # Positive control: denial must not be caused by an unavailable server.
        self.assertTrue(authority.reserve_once("sha256:" + secrets.token_hex(32)))
        self.assertFalse(self.authority(self.primary).reserve_once(self.digest))


if __name__ == "__main__":
    unittest.main()
