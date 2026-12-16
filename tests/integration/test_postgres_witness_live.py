"""Ordered witness tests on separately initialized disposable clusters."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from codeaudit.application.witnessed_rotation import publish_witnessed_rotation
from codeaudit.domain.trust_anchor import TrustAnchor
from codeaudit.infrastructure.postgres_connection import (
    PostgresConnectionConfig, connect_postgres,
)
from codeaudit.infrastructure.postgres_replay_authority import ReservationConnection
from codeaudit.infrastructure.postgres_trust_authority import (
    PostgresTrustPublisher, PostgresTrustReader,
)
from codeaudit.infrastructure.witnessed_trust import load_witnessed_trust_snapshot


class PostgresWitnessLiveTests(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable PostgreSQL fixture required")
        self.authority = PostgresTrustReader(lambda: self.connect(False, False))
        self.witness = PostgresTrustReader(lambda: self.connect(True, False))
        self.authority_publisher = PostgresTrustPublisher(lambda: self.connect(False, True))
        self.witness_publisher = PostgresTrustPublisher(lambda: self.connect(True, True))
        self.initial = TrustAnchor("sha256:" + "a" * 64, 1, 100, 300)
        self.raw = json.dumps({
            "schema_version": 2, "generation": 2,
            "signers": [{
                "signer_id": "reviewer", "public_key_hex": "a" * 64,
                "not_before": 100, "expires_at": 300, "revoked": False,
            }],
            "approvals": [{
                "digest": "sha256:" + "b" * 64,
                "not_before": 100, "expires_at": 300, "revoked": False,
            }],
        }, sort_keys=True).encode("utf-8")
        self.second = TrustAnchor("sha256:" + hashlib.sha256(self.raw).hexdigest(), 2, 100, 300)
        self.third = TrustAnchor("sha256:" + "c" * 64, 3, 100, 300)

    def connect(self, witness: bool, publisher: bool) -> ReservationConnection:
        prefix = "CODEAUDIT_WITNESS" if witness else "CODEAUDIT_TRUST"
        suffix = "PUBLISHER" if publisher else "READER"
        config = PostgresConnectionConfig(
            "localhost", 55434 if witness else 55432, "codeaudit_trust_test",
            "codeaudit_trust_publisher" if publisher else "codeaudit_trust_reader",
            Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
        )
        return connect_postgres(
            config, password=os.environ[prefix + "_" + suffix + "_PASSWORD"],
        )

    def test_publication_and_partial_rotation(self) -> None:
        self.assertEqual(self.authority.current(), self.initial)
        self.assertEqual(self.witness.current(), self.initial)
        self.assertTrue(publish_witnessed_rotation(
            self.initial, self.second, authority=self.authority, witness=self.witness,
            authority_publisher=self.authority_publisher,
            witness_publisher=self.witness_publisher,
        ))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trust.json"
            path.write_bytes(self.raw)
            path.chmod(0o400)
            self.assertEqual(load_witnessed_trust_snapshot(
                path, authority=self.authority, witness=self.witness, now=150,
            ).generation, 2)
            # Simulate an interrupted publication: only the witness advances.
            self.assertTrue(self.witness_publisher.append(self.second, self.third))
            self.assertEqual(self.authority.current(), self.second)
            with self.assertRaises(ValueError):
                load_witnessed_trust_snapshot(
                    path, authority=self.authority, witness=self.witness, now=150,
                )
            self.assertFalse(publish_witnessed_rotation(
                self.second, self.third, authority=self.authority, witness=self.witness,
                authority_publisher=self.authority_publisher,
                witness_publisher=self.witness_publisher,
            ))

    def test_witness_survives_restart(self) -> None:
        self.assertEqual(self.witness.current(), self.third)
        self.assertEqual(self.authority.current(), self.second)
        self.assertFalse(self.witness_publisher.append(self.second, self.third))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trust.json"
            path.write_bytes(self.raw)
            path.chmod(0o400)
            with self.assertRaises(ValueError):
                load_witnessed_trust_snapshot(
                    path, authority=self.authority, witness=self.witness, now=150,
                )


if __name__ == "__main__":
    unittest.main()
