"""Real Ed25519 signatures over synthetic fence observations."""
from __future__ import annotations

from dataclasses import replace
import os
from typing import cast
import unittest
from unittest.mock import Mock, patch

from codeaudit.domain.fence_evidence import FenceObservation, FencePlan
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.infrastructure.signed_fence_evidence import (
    SignedFenceEvidence, SignedFenceVerifier, fence_evidence_message,
)

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    if os.environ.get("CODEAUDIT_REQUIRE_ED25519") == "1":
        raise
    HAS_ED25519 = False
else:
    HAS_ED25519 = True


def fixture_plan() -> FencePlan:
    namespace = "sha256:" + "a" * 64
    previous = WriterEpochRecord(
        WriterEpoch(namespace, 1, 1, "node-a", "node-b"), "sha256:" + "b" * 64,
    )
    proposed = WriterEpochRecord(
        WriterEpoch(namespace, 2, 2, "node-b", "node-c"), "sha256:" + "c" * 64,
    )
    return FencePlan(previous, proposed, "sha256:" + "d" * 64, "sha256:" + "e" * 64)


class SignedFenceBoundaryTest(unittest.TestCase):
    def test_missing_backend_denies_without_exchange(self) -> None:
        controller, witness, clock = Mock(), Mock(), Mock()
        verifier = SignedFenceVerifier(
            controller_key=b"a" * 32, witness_key=b"b" * 32,
            clock=clock, controller=controller, witness=witness,
        )
        with patch.dict("sys.modules", {
            "cryptography": None,
            "cryptography.hazmat.primitives.asymmetric.ed25519": None,
        }):
            self.assertFalse(verifier.assess(fixture_plan()).evidence_matched)
        controller.assert_not_called()
        witness.assert_not_called()
        clock.read.assert_not_called()

    def test_equal_keys_and_callbacks_denied(self) -> None:
        callback = Mock()
        for key, witness in ((b"a" * 32, Mock()), (b"b" * 32, callback),
                             (b"short", Mock())):
            with self.subTest(key_length=len(key)), self.assertRaises(ValueError):
                SignedFenceVerifier(
                    controller_key=b"a" * 32, witness_key=key,
                    clock=Mock(), controller=callback, witness=witness,
                )


@unittest.skipUnless(HAS_ED25519, "optional Ed25519 backend unavailable")
class SignedFenceEvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = fixture_plan()
        self.observation = FenceObservation(self.plan, True, True, True, 100, 110)
        self.controller_key = Ed25519PrivateKey.generate()
        self.witness_key = Ed25519PrivateKey.generate()
        self.clock = Mock()
        self.clock.read.return_value = TrustedTimeWindow(104, 105)
        self.controller = Mock(side_effect=lambda c: self.sign(c, "controller", self.controller_key))
        self.witness = Mock(side_effect=lambda c: self.sign(c, "witness", self.witness_key))
        self.verifier = SignedFenceVerifier(
            controller_key=self.controller_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            witness_key=self.witness_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            clock=self.clock, controller=self.controller, witness=self.witness,
        )

    def sign(self, challenge: bytes, role: str, key: Ed25519PrivateKey,
             observation: FenceObservation | None = None) -> SignedFenceEvidence:
        report = SignedFenceEvidence(
            self.observation if observation is None else observation, bytes(64),
        )
        return replace(report, signature=key.sign(
            fence_evidence_message(report, role=role, challenge=challenge),
        ))

    def deny(self, reason: str) -> None:
        result = self.verifier.assess(self.plan)
        self.assertFalse(result.evidence_matched)
        self.assertEqual(result.reason, reason)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.admission_authorized)

    def test_matching_fresh_reports_never_authorize(self) -> None:
        self.witness.side_effect = lambda c: self.sign(
            c, "witness", self.witness_key, replace(self.observation, not_before=103),
        )
        result = self.verifier.assess(self.plan)
        self.assertTrue(result.evidence_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.admission_authorized)
        self.assertEqual(self.controller.call_args.args, self.witness.call_args.args)

    def test_tampered_control_or_validity(self) -> None:
        for changes in ({"power_off": False}, {"expires_at": 109}):
            with self.subTest(changes=changes):
                def tamper(challenge: bytes) -> SignedFenceEvidence:
                    report = self.sign(challenge, "witness", self.witness_key)
                    return replace(report, observation=replace(report.observation, **changes))
                self.witness.side_effect = tamper
                self.deny("fence-signature-unverified")

    def test_wrong_role(self) -> None:
        self.witness.side_effect = lambda c: self.sign(c, "controller", self.witness_key)
        self.deny("fence-signature-unverified")

    def test_wrong_key(self) -> None:
        self.witness.side_effect = lambda c: self.sign(c, "witness", self.controller_key)
        self.deny("fence-signature-unverified")

    def test_replayed_controller(self) -> None:
        with patch("codeaudit.infrastructure.signed_fence_evidence.secrets.token_bytes",
                   side_effect=[b"a" * 32, b"b" * 32]):
            self.assertTrue(self.verifier.assess(self.plan).evidence_matched)
            self.controller.side_effect = None
            self.controller.return_value = self.sign(b"a" * 32, "controller", self.controller_key)
            self.deny("fence-signature-unverified")
        self.assertEqual(self.witness.call_count, 1)

    def test_signed_resource_hold_or_checkpoint_substitution(self) -> None:
        for plan in (
            replace(self.plan, resource_pin="sha256:" + "f" * 64),
            replace(self.plan, hold_id="sha256:" + "f" * 64),
            replace(self.plan, proposed=replace(self.plan.proposed, checkpoint="sha256:" + "f" * 64)),
        ):
            with self.subTest(plan=plan):
                self.witness.side_effect = lambda c: self.sign(
                    c, "witness", self.witness_key, replace(self.observation, plan=plan),
                )
                self.deny("fence-plan-mismatch")

    def test_signed_incomplete_controls(self) -> None:
        for observation in (
            replace(self.observation, power_off=False),
            replace(self.observation, restart_inhibited=False),
            replace(self.observation, write_access_revoked=False),
        ):
            with self.subTest(observation=observation):
                self.witness.side_effect = lambda c: self.sign(
                    c, "witness", self.witness_key, observation,
                )
                self.deny("fence-controls-unconfirmed")

    def test_final_time_unavailable_or_expired(self) -> None:
        for window, reason in (
            (None, "fence-time-unavailable"),
            (TrustedTimeWindow(109, 110), "fence-observation-expired"),
            (TrustedTimeWindow(99, 100), "fence-observation-expired"),
        ):
            with self.subTest(window=window):
                self.clock.read.return_value = window
                self.deny(reason)

    def test_invalid_plan_denied_before_exchange(self) -> None:
        self.assertFalse(self.verifier.assess(cast(FencePlan, None)).evidence_matched)
        self.controller.assert_not_called()
        self.witness.assert_not_called()
        self.clock.read.assert_not_called()

    def test_controller_unavailable_no_retry(self) -> None:
        self.controller.side_effect = OSError("unavailable")
        self.deny("fence-signature-unverified")
        self.controller.assert_called_once()
        self.witness.assert_not_called()

    def test_witness_unavailable_no_retry(self) -> None:
        self.witness.side_effect = OSError("unavailable")
        self.deny("fence-signature-unverified")
        self.controller.assert_called_once()
        self.witness.assert_called_once()
        self.clock.read.assert_not_called()

    def test_invalid_message_and_signature_shape(self) -> None:
        report = SignedFenceEvidence(self.observation, bytes(64))
        for role, challenge in (("other", bytes(32)), ("controller", bytes(31))):
            with self.subTest(role=role), self.assertRaises(ValueError):
                fence_evidence_message(report, role=role, challenge=challenge)
        with self.assertRaises(ValueError):
            replace(report, signature=bytes(63))
