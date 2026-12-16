"""Connection contract tests with no network or real credentials."""
from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from codeaudit.infrastructure.postgres_connection import (
    PostgresConnectionConfig, connect_postgres,
)


class PostgresConnectionTest(unittest.TestCase):
    def setUp(self):
        self.config = PostgresConnectionConfig(
            "replay.example.invalid", 5432, "replay", "worker",
            Path("/trusted/ca.pem"),
        )
        self.credential = "fixture-" + "credential"

    def test_explicit_connection_security_settings(self):
        driver = Mock()
        with patch.dict("sys.modules", {"psycopg": driver}):
            result = connect_postgres(self.config, password=self.credential)
        self.assertIs(result, driver.connect.return_value)
        driver.connect.assert_called_once_with(
            host="replay.example.invalid", port=5432, dbname="replay",
            user="worker", password=self.credential, sslmode="verify-full",
            sslrootcert="/trusted/ca.pem", gssencmode="disable",
            channel_binding="require", target_session_attrs="read-write",
            connect_timeout=5, autocommit=False,
        )

    def test_rejects_multi_host_and_socket_paths(self):
        for host in ("", "one,two", "/tmp/socket", "host name"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                replace(self.config, host=host)

    def test_rejects_invalid_port(self):
        for port in (0, 65536, True):
            with self.subTest(port=port), self.assertRaises(ValueError):
                replace(self.config, port=port)

    def test_rejects_untrusted_relative_ca_path(self):
        for path in (Path("ca.pem"), Path("/trusted/../ca.pem")):
            with self.subTest(path=path), self.assertRaises(ValueError):
                replace(self.config, ca_certificate=path)

    def test_rejects_invalid_identifiers(self):
        for name in ("", "worker,owner", "worker name"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                replace(self.config, user=name)

    def test_rejects_empty_or_nul_credential_without_connecting(self):
        driver = Mock()
        with patch.dict("sys.modules", {"psycopg": driver}):
            for credential in ("", "abc\x00def"):
                with self.assertRaises(ValueError):
                    connect_postgres(self.config, password=credential)
        driver.connect.assert_not_called()

    def test_missing_driver_fails(self):
        with patch.dict("sys.modules", {"psycopg": None}):
            with self.assertRaises(ImportError):
                connect_postgres(self.config, password=self.credential)

    def test_driver_failure_propagates_without_retry(self):
        driver = Mock()
        driver.connect.side_effect = OSError("connection unavailable")
        with patch.dict("sys.modules", {"psycopg": driver}):
            with self.assertRaises(OSError):
                connect_postgres(self.config, password=self.credential)
        driver.connect.assert_called_once()
