"""Real Ed25519 signatures; synthetic independent observations and time."""
from __future__ import annotations

from dataclasses import replace
import os
import unittest
from unittest.mock import Mock

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    if os.environ.get("CODEAUDIT_REQUIRE_ED25519") == "1":
        raise
    HAS_ED25519 = False
else:
    HAS_ED25519 = True

from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.domain.writer_epoch import RecoveryObservation, WriterEpoch, WriterEpochRecord
from codeaudit.infrastructure.signed_recovery_evidence import (
    SignedRecoveryReport, SignedRecoveryVerifier, recovery_signature_message,
)


@unittest.skipUnless(HAS_ED25519, "optional Ed25519 backend unavailable")
class SignedRecoveryEvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        namespace = "sha256:" + "a" * 64
        self.before = WriterEpochRecord(
            WriterEpoch(namespace, 1, 1, "node-a", "node-b"), "sha256:" + "b" * 64,
        )
        self.after = WriterEpochRecord(
            WriterEpoch(namespace, 2, 2, "node-b", "node-c"), "sha256:" + "c" * 64,
        )
        self.report = SignedRecoveryReport(
            RecoveryObservation(
                self.before.topology, self.after.topology, self.after.checkpoint,
                True, True, True, True, True, True,
            ), 100, 160, bytes(64),
        )
        self.controller_private = Ed25519PrivateKey.generate()
        self.witness_private = Ed25519PrivateKey.generate()
        self.controller_key = self.controller_private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw,
        )
        self.witness_key = self.witness_private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw,
        )
        self.clock = Mock()
        self.clock.read.return_value = TrustedTimeWindow(150, 151)
        self.controller = Mock(side_effect=self.sign_controller)
        self.witness = Mock(side_effect=self.sign_witness)
        self.verifier = SignedRecoveryVerifier(
            controller_key=self.controller_key, witness_key=self.witness_key,
            clock=self.clock, controller=self.controller, witness=self.witness,
        )

    def sign(self, challenge: bytes, role: str, private: Ed25519PrivateKey) -> SignedRecoveryReport:
        signature = private.sign(recovery_signature_message(
            self.report, role=role, challenge=challenge, previous=self.before,
        ))
        return replace(self.report, signature=signature)

    def sign_controller(self, challenge: bytes) -> SignedRecoveryReport:
        return self.sign(challenge, "controller", self.controller_private)

    def sign_witness(self, challenge: bytes) -> SignedRecoveryReport:
        return self.sign(challenge, "witness", self.witness_private)

    def test_matching_signed_reports_never_authorize(self) -> None:
        result = self.verifier.assess(self.before, self.after)
        self.assertTrue(result.evidence_matched)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.admission_authorized)
        self.assertFalse(result.execution_authorized)
        self.assertEqual(self.controller.call_args.args, self.witness.call_args.args)

    def test_replayed_reports_denied(self) -> None:
        self.assertTrue(self.verifier.assess(self.before, self.after).evidence_matched)
        challenge = self.controller.call_args.args[0]
        self.controller.side_effect = None
        self.witness.side_effect = None
        self.controller.return_value = self.sign_controller(challenge)
        self.witness.return_value = self.sign_witness(challenge)
        self.assertFalse(self.verifier.assess(self.before, self.after).evidence_matched)
        self.assertNotEqual(self.controller.call_args.args[0], challenge)

    def test_wrong_role_denied(self) -> None:
        self.witness.side_effect = lambda challenge: self.sign(
            challenge, "controller", self.witness_private,
        )
        self.assertFalse(self.verifier.assess(self.before, self.after).evidence_matched)

    def test_wrong_key_denied(self) -> None:
        self.witness.side_effect = lambda challenge: self.sign(
            challenge, "witness", self.controller_private,
        )
        self.assertFalse(self.verifier.assess(self.before, self.after).evidence_matched)

    def test_tampered_observation_denied(self) -> None:
        def tamper(challenge: bytes) -> SignedRecoveryReport:
            signed = self.sign_witness(challenge)
            return replace(signed, observation=replace(signed.observation, old_primary_fenced=False))
        self.witness.side_effect = tamper
        self.assertFalse(self.verifier.assess(self.before, self.after).evidence_matched)

    def test_previous_checkpoint_bound(self) -> None:
        before = replace(self.before, checkpoint="sha256:" + "d" * 64)
        self.assertFalse(self.verifier.assess(before, self.after).evidence_matched)

    def test_proposed_checkpoint_bound(self) -> None:
        after = replace(self.after, checkpoint="sha256:" + "d" * 64)
        self.assertFalse(self.verifier.assess(self.before, after).evidence_matched)

    def test_expiry_uncertainty_and_missing_time_denied(self) -> None:
        for window in (TrustedTimeWindow(159, 160), TrustedTimeWindow(99, 100), None):
            with self.subTest(window=window):
                self.clock.read.return_value = window
                self.assertFalse(self.verifier.assess(self.before, self.after).evidence_matched)

    def test_signed_negative_control_denied(self) -> None:
        self.report = replace(self.report, observation=replace(
            self.report.observation, old_primary_fenced=False,
        ))
        self.assertFalse(self.verifier.assess(self.before, self.after).evidence_matched)

    def test_unavailable_exchange_denied_without_retry(self) -> None:
        self.controller.side_effect = OSError("unavailable")
        self.assertFalse(self.verifier.assess(self.before, self.after).evidence_matched)
        self.controller.assert_called_once()
        self.witness.assert_not_called()

    def test_equal_pinned_keys_rejected(self) -> None:
        with self.assertRaises(ValueError):
            SignedRecoveryVerifier(
                controller_key=self.controller_key, witness_key=self.controller_key,
                clock=self.clock, controller=self.controller, witness=self.witness,
            )

    def test_excessive_validity_rejected(self) -> None:
        with self.assertRaises(ValueError):
            replace(self.report, expires_at=161)
