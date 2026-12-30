"""Exercise orchestration with a separate test authority and real SQLite ledgers.

Signature validation is independently exercised in test_claimed_approval.
This suite isolates ordering and storage failure behavior.
"""
import os
from pathlib import Path
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

from codeaudit.application.run_approval import ApprovalAssessment
from codeaudit.infrastructure.authoritative_approval import assess_authoritative_claim
from codeaudit.infrastructure.replay_ledger import claim_manifest, provision_ledger


class TestAuthority:
    """Test-only separate database; not a production rollback-resistant service."""

    def __init__(self, database: Path):
        self.database = database
        self.calls = 0

    def reserve_once(self, digest: str) -> bool:
        self.calls += 1
        return claim_manifest(self.database, digest)


@unittest.skipUnless(os.name == "posix", "private ledger requires POSIX permissions")
class AuthoritativeApprovalTest(unittest.TestCase):
    def setUp(self):
        local = tempfile.TemporaryDirectory()
        external = tempfile.TemporaryDirectory()
        self.addCleanup(local.cleanup)
        self.addCleanup(external.cleanup)
        self.database = Path(local.name) / "claims.sqlite3"
        remote = Path(external.name) / "claims.sqlite3"
        self.assertTrue(provision_ledger(self.database))
        self.assertTrue(provision_ledger(remote))
        self.authority = TestAuthority(remote)
        self.raw = b"test manifest"
        verifier = patch(
            "codeaudit.infrastructure.authoritative_approval.assess_signed_approval",
            return_value=ApprovalAssessment(True, "approved-content-matched"))
        self.verify = verifier.start()
        self.addCleanup(verifier.stop)

    def assess(self, **changes: Any):
        kwargs: dict[str, Any] = dict(
            signer_id="reviewer", signature=b"", signers=None, store=None,
            now=150, candidate=None, target=None, suite=None,
            database=self.database, authority=self.authority)
        kwargs.update(changes)
        return assess_authoritative_claim(self.raw, **kwargs)

    def test_restored_local_ledger_cannot_reuse_external_reservation(self):
        first = self.assess()
        self.assertTrue(first.claim_committed)
        self.assertFalse(first.execution_authorized)
        self.assertFalse(first.runtime_verified)
        self.assertFalse(first.quality_gate_passed)
        self.database.unlink()
        self.assertTrue(provision_ledger(self.database))
        self.authority = TestAuthority(self.authority.database)
        second = self.assess()
        self.assertFalse(second.claim_committed)
        self.assertEqual(second.reason, "authority-denied")

    def test_unverified_approval_never_reserves(self):
        self.verify.return_value = ApprovalAssessment(False, "signature-unverified")
        self.assertFalse(self.assess().claim_committed)
        self.assertEqual(self.authority.calls, 0)

    def test_authority_failure_never_falls_back_to_local_claim(self):
        with patch.object(self.authority, "reserve_once", side_effect=OSError("offline")):
            self.assertEqual(self.assess().reason, "authority-unavailable")
        self.assertTrue(self.assess().claim_committed)

    def test_non_boolean_authority_response_is_denied(self):
        with patch.object(self.authority, "reserve_once", return_value=1):
            self.assertEqual(self.assess().reason, "authority-denied")
        self.assertTrue(self.assess().claim_committed)

    def test_local_failure_consumes_external_reservation(self):
        missing = self.database.with_name("missing.sqlite3")
        self.assertEqual(self.assess(database=missing).reason, "claim-denied")
        self.assertEqual(self.assess().reason, "authority-denied")

    def test_lost_authority_response_cannot_be_retried_successfully(self):
        reserve = self.authority.reserve_once

        def lose_response(digest: str) -> bool:
            reserve(digest)
            raise OSError("lost response")

        with patch.object(self.authority, "reserve_once", side_effect=lose_response):
            self.assertEqual(self.assess().reason, "authority-unavailable")
        self.assertEqual(self.assess().reason, "authority-denied")
