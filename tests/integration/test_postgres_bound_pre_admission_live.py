"""Composed generation-bound pre-admission on disposable PostgreSQL clusters."""
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.application.witnessed_rotation import publish_witnessed_rotation
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.domain.trust_anchor import TrustAnchor
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.infrastructure.guarded_clock import GuardedClock
from codeaudit.infrastructure.postgres_bound_reservation import PostgresBoundReservation
from codeaudit.infrastructure.postgres_connection import PostgresConnectionConfig, connect_postgres
from codeaudit.infrastructure.postgres_replay_authority import ReservationConnection
from codeaudit.infrastructure.postgres_trust_authority import PostgresTrustPublisher, PostgresTrustReader
from codeaudit.infrastructure.replay_ledger import provision_ledger
from codeaudit.infrastructure.runtime_pre_admission import (
    PreAdmissionEvidence, assess_bound_runtime_pre_admission,
)
from codeaudit.infrastructure.signed_approval import signature_message


class FixtureClock:
    """Synthetic time, only for this disposable integration fixture."""

    def read(self) -> TrustedTimeWindow:
        return TrustedTimeWindow(150, 151)


class BoundPreAdmissionLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable fixture required")
        self.authority = PostgresTrustReader(lambda: self.connect(False, "reader"))
        self.witness = PostgresTrustReader(lambda: self.connect(True, "reader"))
        self.publisher = PostgresTrustPublisher(lambda: self.connect(False, "publisher"))
        self.witness_publisher = PostgresTrustPublisher(lambda: self.connect(True, "publisher"))
        self.replay = PostgresBoundReservation(lambda: self.connect(False, "admission"))
        # Both clocks are synthetic; do not couple fixed UTC to runner speed.
        self.clock = GuardedClock(FixtureClock(), monotonic=lambda: 0)
        previous = self.authority.current()
        if previous is None:
            self.fail("Expected current primary anchor")
        self.assertEqual(previous, self.witness.current())
        self.prepare_approval(previous)

    def connect(self, witness: bool, role: str) -> ReservationConnection:
        prefix = "CODEAUDIT_WITNESS" if witness else "CODEAUDIT_TRUST"
        if role == "admission":
            if witness:
                raise ValueError("Witness has no admission role")
            identity, env_name = "codeaudit_admission_worker", "CODEAUDIT_ADMISSION_PASSWORD"
        else:
            identity = "codeaudit_trust_" + role
            env_name = prefix + "_" + role.upper() + "_PASSWORD"
        return connect_postgres(
            PostgresConnectionConfig(
                "localhost", 55434 if witness else 55432, "codeaudit_bound_test",
                identity, Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
            ),
            password=os.environ[env_name],
        )

    def prepare_approval(self, previous: TrustAnchor) -> None:
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.target = TargetBundle((SourceFile("fixture.py", b"x = 1"),))
        case_id = "case." + secrets.token_hex(8)
        self.suite = TestSuiteBundle((SourceFile("test_fixture.py", b"# synthetic"),), (case_id,))
        self.request = IsolatedTestRequest(
            SandboxPolicy("docker.io/library/python@sha256:" + "a" * 64),
            target_digest(self.target), suite_digest(self.suite), 1,
        )
        self.manifest = json.dumps({"schema_version": 1, **asdict(self.request)},
                                   sort_keys=True).encode("ascii")
        self.signature = private.sign(signature_message("reviewer", self.manifest))
        self.digest = "sha256:" + hashlib.sha256(self.manifest).hexdigest()
        raw = json.dumps({
            "schema_version": 2, "generation": previous.generation + 1,
            "signers": [{
                "signer_id": "reviewer", "public_key_hex": public.hex(),
                "not_before": 100, "expires_at": 300, "revoked": False,
            }],
            "approvals": [{
                "digest": self.digest, "not_before": 100, "expires_at": 300,
                "revoked": False,
            }],
        }, sort_keys=True).encode("utf-8")
        self.anchor = TrustAnchor("sha256:" + hashlib.sha256(raw).hexdigest(),
                                  previous.generation + 1, 100, 300)
        self.assertTrue(publish_witnessed_rotation(
            previous, self.anchor, authority=self.authority, witness=self.witness,
            authority_publisher=self.publisher, witness_publisher=self.witness_publisher,
        ))
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "trust.json"
        self.path.write_bytes(raw)
        self.path.chmod(0o400)
        self.database = Path(directory.name) / "claims.sqlite3"
        self.assertTrue(provision_ledger(self.database))

    def assess(self, signature: bytes) -> PreAdmissionEvidence:
        return assess_bound_runtime_pre_admission(
            self.manifest, signer_id="reviewer", signature=signature,
            candidate=self.request, target=self.target, suite=self.suite,
            snapshot_path=self.path, authority=self.authority, witness=self.witness,
            clock=self.clock, replay=self.replay, database=self.database,
        )

    def test_composed_claim_and_replay_after_local_restore(self) -> None:
        result = self.assess(self.signature)
        self.assertTrue(result.approval_matched)
        self.assertTrue(result.reservation_confirmed)
        self.assertTrue(result.local_claim_confirmed)
        self.assertTrue(result.final_recheck_passed)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.runtime_verified)
        self.assertFalse(result.quality_gate_passed)
        self.database.unlink()
        self.assertTrue(provision_ledger(self.database))
        denied = self.assess(self.signature)
        self.assertEqual(denied.reason, "reservation-denied")
        self.assertFalse(denied.local_claim_confirmed)
        self.assertFalse(denied.execution_authorized)

    def test_invalid_signature_does_not_consume_bound_claim(self) -> None:
        denied = self.assess(b"x" * 64)
        self.assertFalse(denied.approval_matched)
        self.assertFalse(denied.reservation_confirmed)
        self.assertTrue(self.assess(self.signature).final_recheck_passed)


if __name__ == "__main__":
    unittest.main()
