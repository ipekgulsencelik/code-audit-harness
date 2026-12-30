"""Ordered witness tests on separately initialized disposable clusters."""
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.infrastructure.guarded_clock import GuardedClock
from codeaudit.infrastructure.replay_ledger import provision_ledger
from codeaudit.infrastructure.runtime_pre_admission import assess_runtime_pre_admission
from codeaudit.infrastructure.signed_approval import signature_message
from codeaudit.application.witnessed_rotation import publish_witnessed_rotation
from codeaudit.domain.trust_anchor import TrustAnchor
from codeaudit.infrastructure.postgres_connection import (
    PostgresConnectionConfig, connect_postgres,
)
from codeaudit.infrastructure.postgres_replay_authority import PostgresReplayAuthority, ReservationConnection
from codeaudit.infrastructure.postgres_trust_authority import (
    PostgresTrustPublisher, PostgresTrustReader,
)
from codeaudit.infrastructure.witnessed_trust import load_witnessed_trust_snapshot


class FixtureClock:
    """Synthetic UTC for test protocol verification, never production time."""

    def read(self) -> TrustedTimeWindow:
        return TrustedTimeWindow(150, 151)


class PostgresWitnessLiveTests(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable PostgreSQL fixture required")
        self.authority = PostgresTrustReader(lambda: self.connect(False, False))
        self.witness = PostgresTrustReader(lambda: self.connect(True, False))
        self.authority_publisher = PostgresTrustPublisher(lambda: self.connect(False, True))
        self.witness_publisher = PostgresTrustPublisher(lambda: self.connect(True, True))
        self.initial = TrustAnchor("sha256:" + "a" * 64, 1, 100, 300)
        # Fixed test-only seed makes the snapshot identical across subprocesses.
        private = Ed25519PrivateKey.from_private_bytes(b"\x07" * 32)
        key = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.target = TargetBundle((SourceFile("witness_fixture.py", b"x = 1"),))
        self.suite = TestSuiteBundle((SourceFile("test_witness_fixture.py", b"# fixture"),), ("case.one",))
        self.request = IsolatedTestRequest(
            SandboxPolicy("docker.io/library/python@sha256:" + "a" * 64),
            target_digest(self.target), suite_digest(self.suite), 1,
        )
        self.manifest = json.dumps({"schema_version": 1, **asdict(self.request)},
                                   sort_keys=True).encode("ascii")
        self.signature = private.sign(signature_message("reviewer", self.manifest))
        self.raw = json.dumps({
            "schema_version": 2, "generation": 2,
            "signers": [{
                "signer_id": "reviewer", "public_key_hex": key.hex(),
                "not_before": 100, "expires_at": 300, "revoked": False,
            }],
            "approvals": [{
                "digest": "sha256:" + hashlib.sha256(self.manifest).hexdigest(),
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

    def test_publication_and_pre_admission(self) -> None:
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
            database = Path(directory) / "claims.sqlite3"
            self.assertTrue(provision_ledger(database))
            replay = PostgresReplayAuthority(self.replay_connection)
            # Both clocks are synthetic; do not couple fixed UTC to runner speed.
            clock = GuardedClock(FixtureClock(), monotonic=lambda: 0)

            def assess():
                return assess_runtime_pre_admission(
                    self.manifest, signer_id="reviewer", signature=self.signature,
                    candidate=self.request, target=self.target, suite=self.suite,
                    snapshot_path=path, authority=self.authority, witness=self.witness,
                    clock=clock, replay=replay, database=database,
                )

            result = assess()
            self.assertTrue(result.final_recheck_passed)
            self.assertTrue(result.reservation_confirmed)
            self.assertTrue(result.local_claim_confirmed)
            self.assertFalse(result.execution_authorized)
            self.assertFalse(result.runtime_verified)
            self.assertFalse(result.quality_gate_passed)
            database.unlink()
            self.assertTrue(provision_ledger(database))
            self.assertEqual(assess().reason, "reservation-denied")

    def replay_connection(self) -> ReservationConnection:
        return connect_postgres(
            PostgresConnectionConfig(
                "localhost", 55432, "codeaudit_replay_test", "codeaudit_replay_worker",
                Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
            ),
            password=os.environ["CODEAUDIT_POSTGRES_TEST_PASSWORD"],
        )

    def test_partial_rotation_denied(self) -> None:
        self.assertEqual(self.authority.current(), self.second)
        self.assertEqual(self.witness.current(), self.second)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trust.json"
            path.write_bytes(self.raw)
            path.chmod(0o400)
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
