"""Mandatory live tests, run only against the disposable CI PostgreSQL fixture."""
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import secrets
import unittest

import psycopg

from codeaudit.infrastructure.postgres_connection import (
    PostgresConnectionConfig,
    connect_postgres,
)
from codeaudit.infrastructure.postgres_replay_authority import PostgresReplayAuthority


class PostgresLiveTests(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable PostgreSQL fixture required")
        self.password = os.environ["CODEAUDIT_POSTGRES_TEST_PASSWORD"]
        self.config = PostgresConnectionConfig(
            host="localhost",
            port=55432,
            database="codeaudit_replay_test",
            user="codeaudit_replay_worker",
            ca_certificate=Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
        )
        self.authority = PostgresReplayAuthority(
            lambda: connect_postgres(self.config, password=self.password)
        )

    @staticmethod
    def digest() -> str:
        return "sha256:" + secrets.token_hex(32)

    def test_tls_session(self) -> None:
        connection = connect_postgres(self.config, password=self.password)
        try:
            cursor = connection.cursor()
            try:
                cursor.execute(
                    "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
                )
                self.assertEqual(cursor.fetchone(), (True,))
            finally:
                cursor.close()
        finally:
            connection.close()

    def test_wrong_hostname_rejected(self) -> None:
        with self.assertRaises(psycopg.OperationalError):
            connect_postgres(
                replace(self.config, host="127.0.0.1"), password=self.password
            )

    def test_wrong_ca_rejected(self) -> None:
        with self.assertRaises(psycopg.OperationalError):
            connect_postgres(
                replace(
                    self.config,
                    ca_certificate=Path(os.environ["CODEAUDIT_POSTGRES_TEST_OTHER_CA"]),
                ),
                password=self.password,
            )

    def test_wrong_password_rejected(self) -> None:
        with self.assertRaises(psycopg.OperationalError):
            connect_postgres(self.config, password=self.password + "-invalid")

    def test_duplicate_rejected_across_connections(self) -> None:
        digest = self.digest()
        self.assertTrue(self.authority.reserve_once(digest))
        self.assertFalse(self.authority.reserve_once(digest))

    def test_concurrent_reservation_has_single_winner(self) -> None:
        digest = self.digest()
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(self.authority.reserve_once, [digest] * 16))
        self.assertEqual(outcomes.count(True), 1)
        self.assertEqual(outcomes.count(False), 15)
        self.assertFalse(self.authority.reserve_once(digest))

    def test_worker_cannot_mutate_or_drop_ledger(self) -> None:
        statements = (
            "UPDATE codeaudit_replay.manifest_claims SET digest = digest",
            "DELETE FROM codeaudit_replay.manifest_claims",
            "TRUNCATE codeaudit_replay.manifest_claims",
            "DROP TABLE codeaudit_replay.manifest_claims",
            "CREATE TABLE codeaudit_replay.forbidden (id integer)",
        )
        digest = self.digest()
        self.assertTrue(self.authority.reserve_once(digest))
        connection = connect_postgres(self.config, password=self.password)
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
        self.assertFalse(self.authority.reserve_once(digest))
