"""Mocked local WAL reader and monitor connection policy tests."""
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from codeaudit.domain.wal_continuity import WalNodeSample, parse_lsn
from codeaudit.infrastructure.postgres_connection import (
    PostgresConnectionConfig, connect_postgres_monitor,
)
from codeaudit.infrastructure.postgres_wal_reader import PostgresWalReader


class PostgresWalReaderTest(unittest.TestCase):
    def setUp(self) -> None:
        self.connection = Mock()
        self.connection.autocommit = False
        self.cursor = self.connection.cursor.return_value
        self.connect = Mock(return_value=self.connection)
        self.primary = PostgresWalReader(self.connect, system_identifier=123, standby=False)
        self.standby = PostgresWalReader(self.connect, system_identifier=123, standby=True)

    def test_primary_sample(self) -> None:
        self.cursor.fetchone.return_value = ("123", "4", "1/200", "false")
        self.assertEqual(self.primary.read(), WalNodeSample(123, 4, False, parse_lsn("1/200")))
        self.connection.rollback.assert_called_once()
        self.connection.commit.assert_not_called()
        self.connection.close.assert_called_once()
        self.assertEqual(self.cursor.execute.call_args_list[0].args, ("SET TRANSACTION READ ONLY",))
        self.assertIn("pg_current_wal_flush_lsn", self.cursor.execute.call_args.args[0])

    def test_standby_sample_keeps_timelines_separate(self) -> None:
        self.cursor.fetchone.return_value = ("123", "4", "1/300", "true", "5", "1/200")
        self.assertEqual(self.standby.read(), WalNodeSample(
            123, 4, True, parse_lsn("1/300"), 5, parse_lsn("1/200"),
        ))
        self.assertIn("pg_stat_wal_receiver", self.cursor.execute.call_args.args[0])
        self.assertIn("w.status = 'streaming'", self.cursor.execute.call_args.args[0])
        self.connection.commit.assert_not_called()

    def test_wrong_cluster_or_role_denied(self) -> None:
        for row in (("124", "4", "1/200", "false"), ("123", "4", "1/200", "true")):
            with self.subTest(row=row):
                self.cursor.fetchone.return_value = row
                self.assertIsNone(self.primary.read())

    def test_missing_or_malformed_primary_denied(self) -> None:
        for row in (None, ("123", "0", "1/200", "false"),
                    ("123", "4", "0/0", "false"), ("123", "4", "invalid", "false"),
                    ("123", "4", "1/200"), ("123", "4", "1/200", False)):
            with self.subTest(row=row):
                self.cursor.fetchone.return_value = row
                self.assertIsNone(self.primary.read())

    def test_missing_standby_coordinates_denied(self) -> None:
        for row in (None, ("123", "4", "1/300", "true", None, "1/200"),
                    ("123", "4", "1/300", "true", "5", None),
                    ("123", "4", "1/300", "false", "5", "1/200")):
            with self.subTest(row=row):
                self.cursor.fetchone.return_value = row
                self.assertIsNone(self.standby.read())

    def test_autocommit_denied(self) -> None:
        self.connection.autocommit = True
        self.assertIsNone(self.primary.read())
        self.connection.cursor.assert_not_called()
        self.connection.close.assert_called_once()

    def test_query_failure_denied_without_retry(self) -> None:
        self.cursor.execute.side_effect = OSError("unavailable")
        self.assertIsNone(self.primary.read())
        self.connect.assert_called_once()
        self.connection.rollback.assert_called_once()
        self.connection.close.assert_called_once()

    def test_connection_failure_denied(self) -> None:
        self.connect.side_effect = OSError("unavailable")
        self.assertIsNone(self.standby.read())
        self.connect.assert_called_once()

    def test_close_failure_denies_sample(self) -> None:
        self.cursor.fetchone.return_value = ("123", "4", "1/200", "false")
        self.connection.close.side_effect = OSError("unavailable")
        self.assertIsNone(self.primary.read())

    def test_monitor_connection_has_fixed_role_and_tls(self) -> None:
        config = PostgresConnectionConfig(
            "monitor.example.invalid", 5432, "replay", "monitor", Path("/trusted/ca.pem"),
        )
        driver = Mock()
        with patch.dict("sys.modules", {"psycopg": driver}):
            for standby, role in ((True, "standby"), (False, "primary")):
                connect_postgres_monitor(config, password="fixture-" + "credential", standby=standby)
                kwargs = driver.connect.call_args.kwargs
                self.assertEqual(kwargs["target_session_attrs"], role)
                self.assertEqual(kwargs["sslmode"], "verify-full")
                self.assertEqual(kwargs["channel_binding"], "require")
                self.assertFalse(kwargs["autocommit"])
