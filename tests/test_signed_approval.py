"""Signed approval regression tests; optional backend must fail closed."""
from dataclasses import asdict, replace
import hashlib
import json
import os
from typing import Any
import unittest
from unittest.mock import patch

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.domain.approval_trust import ApprovalPin, ApprovalTrustStore
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.domain.trusted_signer import TrustedSigner, TrustedSignerRegistry
from codeaudit.infrastructure.signed_approval import assess_signed_approval, signature_message

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    if os.environ.get("CODEAUDIT_REQUIRE_ED25519") == "1":
        raise
    Ed25519PrivateKey = None


class SignedApprovalTest(unittest.TestCase):
    def setUp(self):
        self.target = TargetBundle((SourceFile("app.py", b"x = 1"),))
        self.suite = TestSuiteBundle((SourceFile("test_app.py", b"# fixture"),), ("case.one",))
        self.request = IsolatedTestRequest(
            SandboxPolicy("docker.io/library/python@sha256:" + "a" * 64),
            target_digest(self.target), suite_digest(self.suite), 1,
        )
        self.raw = json.dumps({"schema_version": 1, **asdict(self.request)}).encode("ascii")
        self.pin = ApprovalPin("sha256:" + hashlib.sha256(self.raw).hexdigest(), 100, 200)
        self.store = ApprovalTrustStore((self.pin,))
        self.signer = TrustedSigner("reviewer", b"a" * 32, 100, 200)
        self.signature = b"s" * 64
        if Ed25519PrivateKey is not None:
            private = Ed25519PrivateKey.generate()
            self.signer = replace(self.signer, public_key=private.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw))
            self.signature = private.sign(signature_message("reviewer", self.raw))
        self.registry = TrustedSignerRegistry((self.signer,))

    def assess(self, **changes: Any):
        # Deliberately pass invalid runtime values in negative boundary tests.
        kwargs: dict[str, Any] = dict(signer_id="reviewer", signature=self.signature, signers=self.registry,
                      store=self.store, now=150, candidate=self.request,
                      target=self.target, suite=self.suite)
        raw = changes.pop("raw", self.raw)
        kwargs.update(changes)
        return assess_signed_approval(raw, **kwargs)

    def test_missing_backend_fails_closed(self):
        with patch.dict("sys.modules", {"cryptography": None,
                        "cryptography.exceptions": None,
                        "cryptography.hazmat.primitives.asymmetric.ed25519": None}):
            self.assertEqual(self.assess().reason, "signature-backend-unavailable")

    def test_registry_rejects_duplicate_identity_or_key(self):
        for entries in ((self.signer, self.signer),
                        (self.signer, replace(self.signer, signer_id="other")),
                        (self.signer, replace(self.signer, public_key=b"b" * 32))):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                TrustedSignerRegistry(entries)

    def test_inactive_signers_rejected_before_backend(self):
        for now in (99, 200, True):
            self.assertEqual(self.assess(now=now).reason, "signer-not-active")
        registry = TrustedSignerRegistry((replace(self.signer, revoked=True),))
        self.assertEqual(self.assess(signers=registry).reason, "signer-not-active")
        self.assertEqual(self.assess(signer_id="unknown").reason, "signer-not-active")

    def test_malformed_inputs_rejected(self):
        for signature in (b"", b"s" * 63, b"s" * 65, "bad"):
            self.assertFalse(self.assess(signature=signature).approval_matched)
        for raw in (b"", b"x" * 8193):
            self.assertFalse(self.assess(raw=raw).approval_matched)

    def test_message_framing(self):
        self.assertEqual(signature_message("a", b"bc"),
                         b"codeaudit:run-approval:v1\x00\x00\x01a\x00\x00\x00\x02bc")
        self.assertNotEqual(signature_message("a", b"bc"), signature_message("ab", b"c"))

    @unittest.skipIf(Ed25519PrivateKey is None, "optional Ed25519 backend unavailable")
    def test_valid_signature_is_not_execution_authority(self):
        result = self.assess()
        self.assertTrue(result.approval_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.runtime_verified)
        self.assertFalse(result.quality_gate_passed)

    @unittest.skipIf(Ed25519PrivateKey is None, "optional Ed25519 backend unavailable")
    def test_signature_and_manifest_tampering(self):
        self.assertEqual(self.assess(signature=bytes([self.signature[0] ^ 1])
                                     + self.signature[1:]).reason, "signature-unverified")
        self.assertEqual(self.assess(raw=self.raw + b" ").reason, "signature-unverified")

    @unittest.skipIf(Ed25519PrivateKey is None, "optional Ed25519 backend unavailable")
    def test_signer_substitution_rejected(self):
        registry = TrustedSignerRegistry((replace(self.signer, signer_id="other"),))
        self.assertEqual(self.assess(signer_id="other", signers=registry).reason,
                         "signature-unverified")

    @unittest.skipIf(Ed25519PrivateKey is None, "optional Ed25519 backend unavailable")
    def test_independent_pin_and_bundle_still_required(self):
        store = ApprovalTrustStore((replace(self.pin, revoked=True),))
        self.assertFalse(self.assess(store=store).approval_matched)
        target = TargetBundle((SourceFile("app.py", b"x = 2"),))
        self.assertFalse(self.assess(target=target).approval_matched)

    @unittest.skipIf(Ed25519PrivateKey is None, "optional Ed25519 backend unavailable")
    def test_rfc8032_known_answer(self):
        # RFC 8032 section 7.1, TEST 1 (empty message).
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
        public = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a"
            "0ee172f3daa62325af021a68f707511a")
        signature = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a"
            "84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46b"
            "d25bf5f0595bbe24655141438e7a100b")
        key = Ed25519PublicKey.from_public_bytes(public)
        key.verify(signature, b"")
        with self.assertRaises(InvalidSignature):
            key.verify(signature, b"changed")

    @unittest.skipIf(Ed25519PrivateKey is None, "optional Ed25519 backend unavailable")
    def test_wrong_public_key_rejected(self):
        other = Ed25519PrivateKey.generate().public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        registry = TrustedSignerRegistry((replace(self.signer, public_key=other),))
        self.assertEqual(self.assess(signers=registry).reason, "signature-unverified")
