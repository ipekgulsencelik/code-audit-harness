"""Exercise replay claims against real SQLite files, not a mock."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import unittest

from codeaudit.infrastructure.replay_ledger import claim_manifest

DIGEST = "sha256:" + "a" * 64


class ReplayLedgerTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = Path(self.directory.name) / "claims.sqlite3"
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "CREATE TABLE manifest_claims (digest TEXT NOT NULL PRIMARY KEY)")
            connection.commit()
        finally:
            connection.close()

    def test_claim_persists_across_connections(self):
        self.assertTrue(claim_manifest(self.database, DIGEST))
        self.assertFalse(claim_manifest(self.database, DIGEST))
        self.assertTrue(claim_manifest(self.database, "sha256:" + "b" * 64))

    def test_concurrent_claims_have_one_winner(self):
        def claim(_: int) -> bool:
            return claim_manifest(self.database, DIGEST)

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(claim, range(16)))
        self.assertEqual(sum(results), 1)
        self.assertFalse(claim_manifest(self.database, DIGEST))

    def test_missing_database_does_not_get_created(self):
        missing = self.database.with_name("missing.sqlite3")
        self.assertFalse(claim_manifest(missing, DIGEST))
        self.assertFalse(missing.exists())

    def test_invalid_digest_never_claims(self):
        for value in ("", "sha256:" + "A" * 64, "sha256:" + "a" * 63):
            self.assertFalse(claim_manifest(self.database, value))
        self.assertTrue(claim_manifest(self.database, DIGEST))

    def test_relative_path_rejected(self):
        self.assertFalse(claim_manifest(Path("claims.sqlite3"), DIGEST))

    def test_corrupt_database_rejected(self):
        broken = self.database.with_name("broken.sqlite3")
        broken.write_bytes(b"not a database")
        self.assertFalse(claim_manifest(broken, DIGEST))

    def test_missing_unique_constraint_rejected(self):
        broken = self.database.with_name("wrong.sqlite3")
        connection = sqlite3.connect(broken)
        try:
            connection.execute("CREATE TABLE manifest_claims (digest TEXT)")
            connection.commit()
        finally:
            connection.close()
        self.assertFalse(claim_manifest(broken, DIGEST))

    def test_write_lock_denies_claim(self):
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("BEGIN EXCLUSIVE")
            self.assertFalse(claim_manifest(self.database, DIGEST))
        finally:
            connection.rollback()
            connection.close()
        self.assertTrue(claim_manifest(self.database, DIGEST))
