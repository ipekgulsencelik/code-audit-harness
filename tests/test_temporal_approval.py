"""Temporal approval regression tests with genuine Ed25519 verification."""
from dataclasses import asdict, replace
import hashlib
import json
import os
import unittest
from unittest.mock import Mock

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.domain.approval_trust import ApprovalPin, ApprovalTrustStore
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.domain.trusted_signer import TrustedSigner, TrustedSignerRegistry
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.infrastructure.signed_approval import signature_message
from codeaudit.infrastructure.temporal_approval import assess_temporal_approval

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    if os.environ.get("CODEAUDIT_REQUIRE_ED25519") == "1":
        raise
    HAS_ED25519 = False
else:
    HAS_ED25519 = True


@unittest.skipUnless(HAS_ED25519, "optional Ed25519 backend unavailable")
class TemporalApprovalTest(unittest.TestCase):
    def setUp(self) -> None:
        self.target = TargetBundle((SourceFile("app.py", b"x = 1"),))
        self.suite = TestSuiteBundle((SourceFile("test_app.py", b"# fixture"),), ("case.one",))
        self.request = IsolatedTestRequest(
            SandboxPolicy("docker.io/library/python@sha256:" + "a" * 64),
            target_digest(self.target), suite_digest(self.suite), 1,
        )
        self.raw = json.dumps({"schema_version": 1, **asdict(self.request)}).encode("ascii")
        self.pin = ApprovalPin("sha256:" + hashlib.sha256(self.raw).hexdigest(), 100, 200)
        self.private = Ed25519PrivateKey.generate()
        self.signer = TrustedSigner(
            "reviewer", self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            100, 200,
        )
        self.signature = self.private.sign(signature_message("reviewer", self.raw))
        self.clock = Mock()
        self.clock.read.side_effect = [TrustedTimeWindow(150, 151), TrustedTimeWindow(152, 153)]

    def assess(self):
        return assess_temporal_approval(
            self.raw, signer_id="reviewer", signature=self.signature,
            signers=TrustedSignerRegistry((self.signer,)), store=ApprovalTrustStore((self.pin,)),
            clock=self.clock, candidate=self.request, target=self.target, suite=self.suite,
        )

    def test_valid_window_never_authorizes_runtime(self) -> None:
        result = self.assess()
        self.assertTrue(result.approval_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.runtime_verified)
        self.assertFalse(result.quality_gate_passed)

    def test_signer_not_yet_valid(self) -> None:
        self.signer = replace(self.signer, not_before=151)
        self.assertFalse(self.assess().approval_matched)

    def test_signer_expiry_inside_window(self) -> None:
        self.signer = replace(self.signer, expires_at=151)
        self.assertFalse(self.assess().approval_matched)

    def test_pin_not_yet_valid(self) -> None:
        self.pin = replace(self.pin, not_before=151)
        self.assertFalse(self.assess().approval_matched)

    def test_pin_expiry_inside_window(self) -> None:
        self.pin = replace(self.pin, expires_at=151)
        self.assertFalse(self.assess().approval_matched)

    def test_signer_expires_during_verification(self) -> None:
        self.signer = replace(self.signer, expires_at=153)
        self.assertEqual(self.assess().reason, "signer-expired-during-verification")

    def test_pin_expires_during_verification(self) -> None:
        self.pin = replace(self.pin, expires_at=153)
        self.assertEqual(self.assess().reason, "approval-pin-expired-during-verification")

    def test_revoked_signer(self) -> None:
        self.signer = replace(self.signer, revoked=True)
        self.assertFalse(self.assess().approval_matched)

    def test_revoked_pin(self) -> None:
        self.pin = replace(self.pin, revoked=True)
        self.assertFalse(self.assess().approval_matched)

    def test_missing_initial_clock(self) -> None:
        self.clock.read.side_effect = [None]
        self.assertFalse(self.assess().approval_matched)

    def test_missing_final_clock(self) -> None:
        self.clock.read.side_effect = [TrustedTimeWindow(150, 151), None]
        self.assertFalse(self.assess().approval_matched)

    def test_clock_regression(self) -> None:
        self.clock.read.side_effect = [TrustedTimeWindow(150, 151), TrustedTimeWindow(149, 150)]
        self.assertFalse(self.assess().approval_matched)

    def test_invalid_signature(self) -> None:
        self.signature = b"x" * 64
        self.assertFalse(self.assess().approval_matched)
        self.clock.read.assert_called_once()

    def test_clock_exception(self) -> None:
        self.clock.read.side_effect = OSError("unavailable")
        self.assertFalse(self.assess().approval_matched)
