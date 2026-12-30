"""Pre-admission orchestration with real protected files and SQLite claims."""
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.domain.trust_anchor import TrustAnchor
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.infrastructure.guarded_clock import GuardedClock
from codeaudit.infrastructure.replay_ledger import claim_manifest, provision_ledger
from codeaudit.infrastructure.runtime_pre_admission import (
    PreAdmissionEvidence, assess_bound_runtime_pre_admission, assess_runtime_pre_admission,
)
from codeaudit.infrastructure.signed_approval import signature_message

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    if os.environ.get("CODEAUDIT_REQUIRE_ED25519") == "1":
        raise
    HAS_ED25519 = False
else:
    HAS_ED25519 = True


@unittest.skipUnless(os.name == "posix", "private ledger requires POSIX")
@unittest.skipUnless(HAS_ED25519, "optional Ed25519 backend unavailable")
class RuntimePreAdmissionTest(unittest.TestCase):
    def setUp(self) -> None:
        private = Ed25519PrivateKey.generate()
        key = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.target = TargetBundle((SourceFile("app.py", b"x = 1"),))
        self.suite = TestSuiteBundle((SourceFile("test_app.py", b"# fixture"),), ("case.one",))
        self.request = IsolatedTestRequest(
            SandboxPolicy("docker.io/library/python@sha256:" + "a" * 64),
            target_digest(self.target), suite_digest(self.suite), 1,
        )
        self.raw = json.dumps({"schema_version": 1, **asdict(self.request)}).encode("ascii")
        self.digest = "sha256:" + hashlib.sha256(self.raw).hexdigest()
        self.signature = private.sign(signature_message("reviewer", self.raw))
        snapshot = json.dumps({
            "schema_version": 2, "generation": 7,
            "signers": [{
                "signer_id": "reviewer", "public_key_hex": key.hex(),
                "not_before": 100, "expires_at": 200, "revoked": False,
            }],
            "approvals": [{
                "digest": self.digest, "not_before": 100, "expires_at": 200,
                "revoked": False,
            }],
        }).encode("utf-8")
        directory = tempfile.TemporaryDirectory()
        remote = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(remote.cleanup)
        self.path = Path(directory.name) / "trust.json"
        self.path.write_bytes(snapshot)
        self.path.chmod(0o400)
        self.database = Path(directory.name) / "local.sqlite3"
        self.remote = Path(remote.name) / "external.sqlite3"
        self.assertTrue(provision_ledger(self.database))
        self.assertTrue(provision_ledger(self.remote))
        self.anchor = TrustAnchor("sha256:" + hashlib.sha256(snapshot).hexdigest(), 7, 100, 300)
        self.authority = Mock()
        self.witness = Mock()
        self.authority.current.return_value = self.anchor
        self.witness.current.return_value = self.anchor
        self.source = Mock()
        self.source.read.return_value = TrustedTimeWindow(150, 151)
        self.clock = GuardedClock(self.source, monotonic=lambda: 0)
        self.replay = Mock()
        self.replay.reserve_once.side_effect = lambda digest: claim_manifest(self.remote, digest)

    def assess(self) -> PreAdmissionEvidence:
        return assess_runtime_pre_admission(
            self.raw, signer_id="reviewer", signature=self.signature,
            candidate=self.request, target=self.target, suite=self.suite,
            snapshot_path=self.path, authority=self.authority, witness=self.witness,
            clock=self.clock, replay=self.replay, database=self.database,
        )

    def test_confirmed_evidence_never_authorizes_execution(self) -> None:
        result = self.assess()
        self.assertTrue(result.approval_matched)
        self.assertTrue(result.reservation_confirmed)
        self.assertTrue(result.local_claim_confirmed)
        self.assertTrue(result.final_recheck_passed)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.runtime_verified)
        self.assertFalse(result.quality_gate_passed)

    def test_replay_denied_after_local_restore(self) -> None:
        self.assertTrue(self.assess().final_recheck_passed)
        self.database.unlink()
        self.assertTrue(provision_ledger(self.database))
        second = self.assess()
        self.assertEqual(second.reason, "reservation-denied")
        self.assertFalse(second.local_claim_confirmed)

    def test_invalid_signature_does_not_consume(self) -> None:
        self.signature = b"x" * 64
        self.assertFalse(self.assess().approval_matched)
        self.replay.reserve_once.assert_not_called()

    def test_initial_witness_mismatch_does_not_consume(self) -> None:
        self.witness.current.return_value = replace(self.anchor, generation=8)
        self.assertFalse(self.assess().reservation_confirmed)
        self.replay.reserve_once.assert_not_called()

    def test_changed_anchor_before_reservation(self) -> None:
        other = replace(self.anchor, expires_at=299)
        self.authority.current.side_effect = [self.anchor, self.anchor, other, other]
        self.witness.current.side_effect = [self.anchor, self.anchor, other, other]
        self.assertEqual(self.assess().reason, "trust-changed")
        self.replay.reserve_once.assert_not_called()

    def test_local_failure_consumes_external_reservation(self) -> None:
        self.database.unlink()
        result = self.assess()
        self.assertTrue(result.reservation_confirmed)
        self.assertFalse(result.local_claim_confirmed)
        self.assertFalse(claim_manifest(self.remote, self.digest))

    def test_lost_reservation_acknowledgement_never_retries(self) -> None:
        def lose(digest: str) -> bool:
            claim_manifest(self.remote, digest)
            raise OSError("lost acknowledgement")

        self.replay.reserve_once.side_effect = lose
        result = self.assess()
        self.assertFalse(result.reservation_confirmed)
        self.assertFalse(result.local_claim_confirmed)
        self.replay.reserve_once.assert_called_once()
        self.assertFalse(claim_manifest(self.remote, self.digest))

    def test_non_boolean_reservation_denied(self) -> None:
        self.replay.reserve_once.side_effect = None
        self.replay.reserve_once.return_value = 1
        self.assertFalse(self.assess().local_claim_confirmed)
        self.assertTrue(claim_manifest(self.database, self.digest))

    def test_witness_rotation_after_reservation_denied(self) -> None:
        def rotate(digest: str) -> bool:
            result = claim_manifest(self.remote, digest)
            self.witness.current.return_value = replace(self.anchor, generation=8)
            return result

        self.replay.reserve_once.side_effect = rotate
        result = self.assess()
        self.assertTrue(result.reservation_confirmed)
        self.assertTrue(result.local_claim_confirmed)
        self.assertFalse(result.final_recheck_passed)
        self.assertFalse(claim_manifest(self.remote, self.digest))

    def test_expiry_after_reservation_denied(self) -> None:
        def expire(digest: str) -> bool:
            result = claim_manifest(self.remote, digest)
            self.source.read.return_value = TrustedTimeWindow(200, 201)
            return result

        self.replay.reserve_once.side_effect = expire
        result = self.assess()
        self.assertTrue(result.local_claim_confirmed)
        self.assertFalse(result.final_recheck_passed)

    def test_clock_outage_denied_before_reservation(self) -> None:
        self.source.read.return_value = None
        self.assertFalse(self.assess().approval_matched)
        self.replay.reserve_once.assert_not_called()

    def test_final_clock_failure_preserves_claim_evidence(self) -> None:
        self.source.read.side_effect = [TrustedTimeWindow(150, 151)] * 14 + [None]
        result = self.assess()
        self.assertTrue(result.local_claim_confirmed)
        self.assertFalse(result.final_recheck_passed)


    def assess_bound(self) -> PreAdmissionEvidence:
        return assess_bound_runtime_pre_admission(
            self.raw, signer_id="reviewer", signature=self.signature,
            candidate=self.request, target=self.target, suite=self.suite,
            snapshot_path=self.path, authority=self.authority, witness=self.witness,
            clock=self.clock, replay=self.replay, database=self.database,
        )

    def test_bound_reservation_receives_exact_anchor_and_time(self) -> None:
        self.replay.reserve.return_value = True
        result = self.assess_bound()
        self.replay.reserve.assert_called_once_with(
            self.digest, anchor=self.anchor, window=TrustedTimeWindow(150, 151),
        )
        self.replay.reserve_once.assert_not_called()
        self.assertTrue(result.final_recheck_passed)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.runtime_verified)
        self.assertFalse(result.quality_gate_passed)

    def test_bound_denial_has_no_legacy_fallback(self) -> None:
        self.replay.reserve.return_value = False
        result = self.assess_bound()
        self.assertEqual(result.reason, "reservation-denied")
        self.replay.reserve.assert_called_once()
        self.replay.reserve_once.assert_not_called()
        self.assertTrue(claim_manifest(self.database, self.digest))

    def test_bound_ambiguous_claim_has_no_retry_or_fallback(self) -> None:
        self.replay.reserve.side_effect = OSError("lost acknowledgement")
        result = self.assess_bound()
        self.assertFalse(result.reservation_confirmed)
        self.assertFalse(result.local_claim_confirmed)
        self.replay.reserve.assert_called_once()
        self.replay.reserve_once.assert_not_called()

    def test_bound_expiry_before_reservation_denies_without_claim(self) -> None:
        self.source.read.side_effect = (
            [TrustedTimeWindow(150, 151)] * 8 + [TrustedTimeWindow(199, 200)]
        )
        result = self.assess_bound()
        self.assertTrue(result.approval_matched)
        self.assertFalse(result.reservation_confirmed)
        self.replay.reserve.assert_not_called()
        self.replay.reserve_once.assert_not_called()

    def test_bound_witness_change_after_claim_denies_final_evidence(self) -> None:
        def rotate(digest: str, *, anchor: TrustAnchor, window: TrustedTimeWindow) -> bool:
            self.witness.current.return_value = replace(anchor, generation=8)
            return claim_manifest(self.remote, digest)

        self.replay.reserve.side_effect = rotate
        result = self.assess_bound()
        self.assertTrue(result.reservation_confirmed)
        self.assertTrue(result.local_claim_confirmed)
        self.assertFalse(result.final_recheck_passed)
        self.assertFalse(claim_manifest(self.remote, self.digest))
        self.replay.reserve_once.assert_not_called()
