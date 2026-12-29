"""Replay protection is durable bookkeeping only, never run authorization."""
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from typing import Any
import unittest
from unittest.mock import Mock

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.domain.approval_replay import ReplayClaimStatus
from codeaudit.domain.approval_trust import ApprovalPin, ApprovalTrustStore
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.approval_replay_ledger import ReplayLedgerError, SQLiteReplayLedger, _open_existing
from codeaudit.infrastructure.registered_approval import claim_registered_approval

FIRST = "sha256:" + "a" * 64
SECOND = "sha256:" + "b" * 64


@unittest.skipUnless(sys.platform == "linux", "owner-private Linux SQLite ledger required")
class SQLiteReplayLedgerTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.path = self.directory / "claims #1?.sqlite3"
        self.ledger = SQLiteReplayLedger(self.path)

    def test_reopened_claim_connection_uses_extra_sync(self) -> None:
        self.ledger.initialize()
        with closing(_open_existing(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA synchronous").fetchone(), (3,))
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(), ("delete",))

    def test_missing_ledger_is_not_created_by_claim(self) -> None:
        self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.UNAVAILABLE)
        self.assertFalse(self.path.exists())

    def test_claim_persists_across_instances_and_reinitialization_is_rejected(self) -> None:
        self.ledger.initialize()
        self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.RECORDED)
        with self.assertRaises(ReplayLedgerError):
            SQLiteReplayLedger(self.path).initialize()
        self.assertIs(SQLiteReplayLedger(self.path).claim(FIRST, now=150),
                      ReplayClaimStatus.ALREADY_CLAIMED)
        self.assertIs(self.ledger.claim(SECOND, now=150), ReplayClaimStatus.RECORDED)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_concurrent_claims_have_exactly_one_winner(self) -> None:
        self.ledger.initialize()
        barrier = Barrier(8)

        def contender(_: int) -> ReplayClaimStatus:
            barrier.wait(timeout=5)
            return SQLiteReplayLedger(self.path).claim(FIRST, now=100)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(contender, range(8)))
        self.assertEqual(results.count(ReplayClaimStatus.RECORDED), 1)
        # A busy contender may fail closed on a heavily loaded CI worker.
        self.assertEqual(results.count(ReplayClaimStatus.ALREADY_CLAIMED) +
                         results.count(ReplayClaimStatus.UNAVAILABLE), 7)
        self.assertIs(self.ledger.claim(FIRST, now=101), ReplayClaimStatus.ALREADY_CLAIMED)

    def test_busy_ledger_fails_closed_and_does_not_consume(self) -> None:
        self.ledger.initialize()
        db = sqlite3.connect(self.path)
        try:
            db.execute("BEGIN IMMEDIATE")
            self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.UNAVAILABLE)
        finally:
            db.close()
        self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.RECORDED)

    def test_corrupt_or_uninitialized_ledger_is_not_overwritten(self) -> None:
        for raw in (b"", b"not sqlite"):
            self.path.write_bytes(raw)
            self.path.chmod(0o600)
            self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.UNAVAILABLE)
            with self.assertRaises(ReplayLedgerError):
                self.ledger.initialize()
            self.assertEqual(self.path.read_bytes(), raw)

    def test_wrong_schema_or_version_fails_closed(self) -> None:
        self.ledger.initialize()
        db = sqlite3.connect(self.path)
        try:
            db.execute("PRAGMA user_version=2")
            self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.UNAVAILABLE)
            db.execute("PRAGMA user_version=1")
            db.execute("CREATE TABLE extra (value INTEGER)")
            db.commit()
            self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.UNAVAILABLE)
        finally:
            db.close()

    def test_unexpected_journal_mode_fails_closed(self) -> None:
        self.ledger.initialize()
        db = sqlite3.connect(self.path)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.UNAVAILABLE)
        finally:
            db.close()

    def test_unsafe_permissions_are_rejected(self) -> None:
        self.ledger.initialize()
        self.path.chmod(0o644)
        self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.UNAVAILABLE)
        self.path.chmod(0o600)
        self.directory.chmod(0o755)
        self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.UNAVAILABLE)
        self.directory.chmod(0o700)

    def test_symlink_and_hardlink_are_rejected(self) -> None:
        self.ledger.initialize()
        alias = self.directory / "link"
        alias.symlink_to(self.path)
        self.assertIs(SQLiteReplayLedger(alias).claim(FIRST, now=100), ReplayClaimStatus.UNAVAILABLE)
        alias.unlink()
        os.link(self.path, alias)
        self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.UNAVAILABLE)
        alias.unlink()
        self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.RECORDED)

    def test_invalid_values_do_not_consume_an_approval(self) -> None:
        self.ledger.initialize()
        invalid: tuple[tuple[Any, Any], ...] = (("bad", 100), (FIRST, True),
                                                (FIRST, -1), (FIRST, 100.5), (None, 100))
        for digest, now in invalid:
            self.assertIs(self.ledger.claim(digest, now=now), ReplayClaimStatus.UNAVAILABLE)
        self.assertIs(self.ledger.claim(FIRST, now=100), ReplayClaimStatus.RECORDED)

    def test_relative_path_is_rejected(self) -> None:
        relative = SQLiteReplayLedger(Path("claims-test.sqlite3"))
        with self.assertRaises(ReplayLedgerError):
            relative.initialize()
        self.assertIs(relative.claim(FIRST, now=100), ReplayClaimStatus.UNAVAILABLE)


class RegisteredReplayTest(unittest.TestCase):
    def setUp(self) -> None:
        self.target = TargetBundle((SourceFile("app.py", b"value = 1"),))
        self.suite = TestSuiteBundle((SourceFile("test_app.py", b"# fixture"),), ("case.one",))
        self.request = IsolatedTestRequest(
            SandboxPolicy("docker.io/library/python@sha256:" + "a" * 64),
            target_digest(self.target), suite_digest(self.suite), 1,
        )
        self.raw = json.dumps({"schema_version": 1, **asdict(self.request)}).encode("ascii")
        self.digest = "sha256:" + hashlib.sha256(self.raw).hexdigest()
        self.pin = ApprovalPin(self.digest, 100, 200)
        self.store = ApprovalTrustStore((self.pin,))
        self.ledger = Mock()
        self.ledger.claim.return_value = ReplayClaimStatus.RECORDED

    def assess(self, *, now: int = 150, raw: bytes | None = None,
               store: ApprovalTrustStore | None = None):
        return claim_registered_approval(
            self.raw if raw is None else raw, store=self.store if store is None else store,
            now=now, candidate=self.request, target=self.target, suite=self.suite, ledger=self.ledger)

    def test_matched_approval_claims_exact_digest_without_authorizing(self) -> None:
        result = self.assess()
        self.ledger.claim.assert_called_once_with(self.digest, now=150)
        self.assertIs(result.status, ReplayClaimStatus.RECORDED)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.runtime_verified)
        self.assertFalse(result.quality_gate_passed)

    def test_unmatched_approval_never_consumed(self) -> None:
        revoked = ApprovalTrustStore((replace(self.pin, revoked=True),))
        for result in (self.assess(now=200), self.assess(raw=self.raw + b" "),
                       self.assess(store=revoked)):
            self.assertIs(result.status, ReplayClaimStatus.APPROVAL_UNMATCHED)
        self.target = TargetBundle((SourceFile("app.py", b"value = 2"),))
        self.assertIs(self.assess().status, ReplayClaimStatus.APPROVAL_UNMATCHED)
        self.ledger.claim.assert_not_called()

    def test_replay_or_unavailable_never_authorizes(self) -> None:
        for status in (ReplayClaimStatus.ALREADY_CLAIMED, ReplayClaimStatus.UNAVAILABLE):
            self.ledger.claim.return_value = status
            result = self.assess()
            self.assertIs(result.status, status)
            self.assertFalse(result.execution_authorized)

    def test_ledger_exception_or_invalid_result_fails_closed(self) -> None:
        self.ledger.claim.return_value = True
        self.assertIs(self.assess().status, ReplayClaimStatus.UNAVAILABLE)
        self.ledger.claim.side_effect = RuntimeError("fixture")
        self.assertIs(self.assess().status, ReplayClaimStatus.UNAVAILABLE)

    @unittest.skipUnless(sys.platform == "linux", "Linux ledger required")
    def test_real_matched_claim_then_replay(self) -> None:
        with TemporaryDirectory() as directory:
            ledger = SQLiteReplayLedger(Path(directory) / "claims.sqlite3")
            ledger.initialize()
            for expected in (ReplayClaimStatus.RECORDED, ReplayClaimStatus.ALREADY_CLAIMED):
                result = claim_registered_approval(
                    self.raw, store=self.store, now=150, candidate=self.request,
                    target=self.target, suite=self.suite, ledger=ledger)
                self.assertIs(result.status, expected)
                self.assertFalse(result.execution_authorized)
