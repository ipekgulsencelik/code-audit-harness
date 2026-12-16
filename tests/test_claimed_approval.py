"""Integration tests for signed approvals and real SQLite claims."""
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from typing import Any
import unittest

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.domain.approval_trust import ApprovalPin, ApprovalTrustStore
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.domain.trusted_signer import TrustedSigner, TrustedSignerRegistry
from codeaudit.infrastructure.claimed_approval import assess_and_claim
from codeaudit.infrastructure.signed_approval import signature_message

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    if os.environ.get("CODEAUDIT_REQUIRE_ED25519") == "1":
        raise
    Ed25519PrivateKey = None


@unittest.skipIf(Ed25519PrivateKey is None, "optional Ed25519 backend unavailable")
class ClaimedApprovalTest(unittest.TestCase):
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
        self.target = TargetBundle((SourceFile("app.py", b"x = 1"),))
        self.suite = TestSuiteBundle((SourceFile("test_app.py", b"# fixture"),), ("case.one",))
        self.request = IsolatedTestRequest(
            SandboxPolicy("docker.io/library/python@sha256:" + "a" * 64),
            target_digest(self.target), suite_digest(self.suite), 1,
        )
        self.raw = json.dumps({"schema_version": 1, **asdict(self.request)}).encode("ascii")
        self.pin = ApprovalPin("sha256:" + hashlib.sha256(self.raw).hexdigest(), 100, 200)
        self.store = ApprovalTrustStore((self.pin,))
        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.signers = TrustedSignerRegistry((TrustedSigner("reviewer", public, 100, 200),))
        self.signature = private.sign(signature_message("reviewer", self.raw))

    def assess(self, **changes: Any):
        kwargs: dict[str, Any] = dict(
            signer_id="reviewer", signature=self.signature, signers=self.signers,
            store=self.store, now=150, candidate=self.request, target=self.target,
            suite=self.suite, database=self.database)
        kwargs.update(changes)
        return assess_and_claim(self.raw, **kwargs)

    def test_verified_approval_claimed_once_without_authority(self):
        first = self.assess()
        self.assertTrue(first.approval_matched)
        self.assertTrue(first.claim_committed)
        self.assertFalse(first.execution_authorized)
        self.assertFalse(first.runtime_verified)
        self.assertFalse(first.quality_gate_passed)
        second = self.assess()
        self.assertTrue(second.approval_matched)
        self.assertFalse(second.claim_committed)

    def test_invalid_signature_does_not_consume_claim(self):
        invalid = bytes([self.signature[0] ^ 1]) + self.signature[1:]
        self.assertFalse(self.assess(signature=invalid).claim_committed)
        self.assertTrue(self.assess().claim_committed)

    def test_revoked_pin_does_not_consume_claim(self):
        store = ApprovalTrustStore((replace(self.pin, revoked=True),))
        self.assertFalse(self.assess(store=store).claim_committed)
        self.assertTrue(self.assess().claim_committed)

    def test_bundle_mismatch_does_not_consume_claim(self):
        target = TargetBundle((SourceFile("app.py", b"x = 2"),))
        self.assertFalse(self.assess(target=target).claim_committed)
        self.assertTrue(self.assess().claim_committed)

    def test_missing_ledger_denies_valid_approval(self):
        missing = self.database.with_name("missing.sqlite3")
        result = self.assess(database=missing)
        self.assertTrue(result.approval_matched)
        self.assertFalse(result.claim_committed)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(missing.exists())
