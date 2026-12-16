"""Exercise replay claims against real SQLite files, not a mock."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest

from codeaudit.infrastructure.replay_ledger import claim_manifest, provision_ledger

DIGEST = "sha256:" + "a" * 64


@unittest.skipUnless(os.name == "posix", "private ledger requires POSIX permissions")
class ReplayLedgerTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.database = Path(self.directory.name) / "claims.sqlite3"
        self.assertTrue(provision_ledger(self.database))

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
        broken.chmod(0o600)
        self.assertFalse(claim_manifest(broken, DIGEST))

    def test_missing_unique_constraint_rejected(self):
        broken = self.database.with_name("wrong.sqlite3")
        connection = sqlite3.connect(broken)
        try:
            connection.execute("CREATE TABLE manifest_claims (digest TEXT)")
            connection.commit()
        finally:
            connection.close()
        broken.chmod(0o600)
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

    def test_provision_owner_only_and_never_replaces(self):
        self.assertEqual(stat.S_IMODE(self.database.stat().st_mode), 0o600)
        self.assertTrue(claim_manifest(self.database, DIGEST))
        self.assertFalse(provision_ledger(self.database))
        self.assertFalse(claim_manifest(self.database, DIGEST))

    def test_insecure_file_permissions_denied(self):
        self.database.chmod(0o644)
        self.assertFalse(claim_manifest(self.database, DIGEST))
        self.database.chmod(0o600)
        self.assertTrue(claim_manifest(self.database, DIGEST))

    def test_insecure_directory_denied(self):
        self.database.parent.chmod(0o755)
        try:
            self.assertFalse(claim_manifest(self.database, DIGEST))
            self.assertFalse(provision_ledger(self.database.with_name("new.sqlite3")))
        finally:
            self.database.parent.chmod(0o700)
        self.assertTrue(claim_manifest(self.database, DIGEST))

    def test_symlink_database_denied(self):
        alias = self.database.with_name("alias.sqlite3")
        alias.symlink_to(self.database)
        self.assertFalse(claim_manifest(alias, DIGEST))
        self.assertFalse(provision_ledger(alias))
        self.assertTrue(claim_manifest(self.database, DIGEST))

    def test_hardlink_database_denied(self):
        alias = self.database.with_name("alias.sqlite3")
        os.link(self.database, alias)
        self.assertFalse(claim_manifest(self.database, DIGEST))
        self.assertFalse(claim_manifest(alias, DIGEST))
        alias.unlink()
        self.assertTrue(claim_manifest(self.database, DIGEST))

    def test_unexpected_trigger_denied(self):
        connection = sqlite3.connect(self.database)
        try:
            connection.execute(
                "CREATE TRIGGER unexpected AFTER INSERT ON manifest_claims "
                "BEGIN DELETE FROM manifest_claims; END")
            connection.commit()
        finally:
            connection.close()
        self.assertFalse(claim_manifest(self.database, DIGEST))

    def test_wal_mode_denied(self):
        connection = sqlite3.connect(self.database)
        try:
            self.assertEqual(connection.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
        finally:
            connection.close()
        self.assertFalse(claim_manifest(self.database, DIGEST))
