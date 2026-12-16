"""Real WAL monitor observations on a disposable physical replica pair."""
from dataclasses import replace
import os
from pathlib import Path
import unittest

import psycopg

from codeaudit.domain.wal_continuity import WalNodeSample, parse_lsn
from codeaudit.infrastructure.postgres_connection import (
    PostgresConnectionConfig, connect_postgres_monitor,
)
from codeaudit.infrastructure.postgres_wal_reader import PostgresWalReader


class WalLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable PostgreSQL fixture required.")
        self.credential = os.environ["CODEAUDIT_WAL_MONITOR_PASSWORD"]
        self.system_identifier = int(os.environ["CODEAUDIT_WAL_SYSTEM_IDENTIFIER"])
        self.parent_timeline = int(os.environ["CODEAUDIT_WAL_PARENT_TIMELINE"])
        self.floor = parse_lsn(os.environ["CODEAUDIT_WAL_TEST_LSN"])
        self.primary = PostgresConnectionConfig(
            "localhost", 55432, "codeaudit_replay_test", "codeaudit_wal_monitor",
            Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
        )
        self.standby = replace(self.primary, port=55433)

    def reader(
        self, config: PostgresConnectionConfig, *, standby: bool,
        system_identifier: int | None = None,
    ) -> PostgresWalReader:
        return PostgresWalReader(
            lambda: connect_postgres_monitor(config, password=self.credential, standby=standby),
            system_identifier=self.system_identifier if system_identifier is None else system_identifier,
            standby=standby,
        )

    def require_sample(self, reader: PostgresWalReader) -> WalNodeSample:
        sample = reader.read()
        if sample is None:
            self.fail("Expected live WAL observation.")
        return sample

    def test_streaming_samples(self) -> None:
        primary = self.require_sample(self.reader(self.primary, standby=False))
        standby = self.require_sample(self.reader(self.standby, standby=True))
        self.assertFalse(primary.in_recovery)
        self.assertTrue(standby.in_recovery)
        self.assertEqual(primary.system_identifier, standby.system_identifier)
        self.assertEqual(primary.checkpoint_timeline, self.parent_timeline)
        self.assertEqual(standby.receiver_timeline, self.parent_timeline)
        self.assertGreaterEqual(primary.flush_lsn, self.floor)
        self.assertGreaterEqual(standby.flush_lsn, self.floor)
        if standby.replay_lsn is None:
            self.fail("Expected replay observation.")
        self.assertGreaterEqual(standby.replay_lsn, self.floor)
        self.assertIsNone(self.reader(self.primary, standby=True).read())
        self.assertIsNone(self.reader(self.standby, standby=False).read())
        other_id = 1 if self.system_identifier != 1 else 2
        self.assertIsNone(self.reader(
            self.primary, standby=False, system_identifier=other_id,
        ).read())

    def test_monitor_cannot_write_claims(self) -> None:
        connection = connect_postgres_monitor(self.primary, password=self.credential, standby=False)
        try:
            for statement in (
                "INSERT INTO codeaudit_replay.manifest_claims DEFAULT VALUES",
                "UPDATE codeaudit_replay.manifest_claims SET digest = digest",
                "DELETE FROM codeaudit_replay.manifest_claims",
                "TRUNCATE TABLE codeaudit_replay.manifest_claims",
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

    def test_old_primary_unavailable(self) -> None:
        self.assertIsNone(self.reader(self.primary, standby=False).read())

    def test_promoted_node_changes_role(self) -> None:
        sample = self.require_sample(self.reader(self.standby, standby=False))
        self.assertFalse(sample.in_recovery)
        self.assertEqual(sample.system_identifier, self.system_identifier)
        self.assertGreater(sample.checkpoint_timeline, self.parent_timeline)
        self.assertGreaterEqual(sample.flush_lsn, self.floor)
        self.assertIsNone(sample.receiver_timeline)
        self.assertIsNone(sample.replay_lsn)
        self.assertIsNone(self.reader(self.standby, standby=True).read())
        self.assertIsNone(self.reader(self.primary, standby=False).read())


if __name__ == "__main__":
    unittest.main()
