"""Regression coverage for independent registry policy and manifest binding."""
from dataclasses import asdict, replace
import hashlib
import json
import unittest

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.domain.approval_trust import ApprovalPin, ApprovalTrustStore
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.registered_approval import assess_registered_approval


class ApprovalTrustTest(unittest.TestCase):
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

    def assess(self, now=150, raw=None, store=None):
        return assess_registered_approval(
            self.raw if raw is None else raw, store=self.store if store is None else store,
            now=now, candidate=self.request, target=self.target, suite=self.suite,
        )

    def test_valid_match_never_authorizes_execution(self):
        result = self.assess()
        self.assertTrue(result.approval_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.runtime_verified)
        self.assertFalse(result.quality_gate_passed)

    def test_validity_boundaries(self):
        for now, expected in ((99, False), (100, True), (199, True), (200, False)):
            with self.subTest(now=now):
                self.assertEqual(self.assess(now=now).approval_matched, expected)

    def test_revoked_pin_rejected(self):
        store = ApprovalTrustStore((replace(self.pin, revoked=True),))
        self.assertFalse(self.assess(store=store).approval_matched)

    def test_unknown_pin_and_manifest_drift_rejected(self):
        self.assertFalse(self.assess(raw=self.raw + b" ").approval_matched)

    def test_wrong_clock_type_rejected(self):
        for now in (True, 150.0, "150", -1):
            with self.subTest(now=now):
                self.assertFalse(self.assess(now=now).approval_matched)

    def test_duplicate_and_empty_registry_rejected(self):
        for pins in ((), (self.pin, self.pin)):
            with self.subTest(pins=pins), self.assertRaises(ValueError):
                ApprovalTrustStore(pins)

    def test_invalid_pin_fields(self):
        for changes in ({"digest": "bad"}, {"not_before": True},
                        {"expires_at": 100}, {"revoked": 1}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(self.pin, **changes)

    def test_malformed_registered_manifest_rejected(self):
        raw = b"{}"
        pin = ApprovalPin("sha256:" + hashlib.sha256(raw).hexdigest(), 100, 200)
        self.assertFalse(self.assess(raw=raw, store=ApprovalTrustStore((pin,))).approval_matched)

    def test_candidate_bundle_drift_rejected(self):
        self.target = TargetBundle((SourceFile("app.py", b"x = 2"),))
        self.assertFalse(self.assess().approval_matched)
