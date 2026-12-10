"""Approval integrity is independent of the candidate; no target execution."""
from dataclasses import asdict, replace
import hashlib
import json
from typing import Any
import unittest

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.application.run_approval import assess_approved_request
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.run_approval_manifest import (
    ApprovalManifestError, MAX_MANIFEST_BYTES, assess_pinned_approval, load_pinned_approval,
)

IMAGE = "docker.io/library/python@sha256:" + "a" * 64


def pin(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class RunApprovalTest(unittest.TestCase):
    def setUp(self):
        self.target = TargetBundle((SourceFile("app.py", b"x = 1\n"),))
        self.suite = TestSuiteBundle((SourceFile("test_app.py", b"# approved fixture"),), ("case.one",))
        self.request = IsolatedTestRequest(SandboxPolicy(IMAGE), target_digest(self.target),
                                           suite_digest(self.suite), 1)
        self.raw = self.manifest()
        self.trusted_pin = pin(self.raw)

    def manifest(self) -> bytes:
        return json.dumps({"schema_version": 1, **asdict(self.request)}, sort_keys=True).encode("ascii")

    def assess(self, raw: bytes):
        return assess_pinned_approval(raw, trusted_digest=self.trusted_pin,
                                     candidate=self.request, target=self.target, suite=self.suite)

    def test_exact_pinned_approval_is_not_runtime_authorization(self):
        self.assertEqual(load_pinned_approval(self.raw, trusted_digest=self.trusted_pin), self.request)
        result = self.assess(self.raw)
        self.assertTrue(result.approval_matched)
        self.assertFalse(result.runtime_verified)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.quality_gate_passed)

    def test_manifest_byte_drift_rejected(self):
        self.assertFalse(self.assess(self.raw + b"\n").approval_matched)

    def test_missing_or_invalid_pin(self):
        values: tuple[Any, ...] = ("", None, True, "sha256:" + "A" * 64, "sha256:" + "a" * 63)
        for value in values:
            with self.subTest(value=value), self.assertRaises(ApprovalManifestError):
                load_pinned_approval(self.raw, trusted_digest=value)

    def test_unapproved_candidate_cannot_self_approve(self):
        changed_suite = TestSuiteBundle((SourceFile("test_app.py", b"# substituted fixture"),), ("case.one",))
        changed_request = replace(self.request, suite_digest=suite_digest(changed_suite))
        forged = json.dumps({"schema_version": 1, **asdict(changed_request)}).encode("ascii")
        result = assess_pinned_approval(forged, trusted_digest=self.trusted_pin,
                                       candidate=changed_request, target=self.target, suite=changed_suite)
        self.assertFalse(result.approval_matched)
        self.assertEqual(result.reason, "approval-manifest-unverified")
        self.assertFalse(assess_approved_request(self.request, changed_request, self.target,
                                                 changed_suite).approval_matched)

    def test_every_policy_field_is_bound(self):
        policy = self.request.policy
        for changed in (replace(policy, image=IMAGE[:-1] + "b"), replace(policy, cpu_millis=500),
                        replace(policy, memory_mib=128), replace(policy, pids=32),
                        replace(policy, timeout_seconds=30)):
            with self.subTest(policy=changed):
                candidate = replace(self.request, policy=changed)
                self.assertFalse(assess_approved_request(self.request, candidate, self.target,
                                                         self.suite).approval_matched)

    def test_target_and_suite_case_inventory_are_bound(self):
        for candidate in (replace(self.request, snapshot_digest="sha256:" + "b" * 64),
                          replace(self.request, suite_digest="sha256:" + "c" * 64),
                          replace(self.request, expected_cases=2)):
            self.assertFalse(assess_approved_request(self.request, candidate, self.target,
                                                     self.suite).approval_matched)
        changed = TargetBundle((SourceFile("app.py", b"x = 2\n"),))
        self.assertFalse(assess_approved_request(self.request, self.request, changed,
                                                 self.suite).approval_matched)

    def test_suite_bytes_and_case_ids_rechecked(self):
        for changed in (replace(self.suite, case_ids=("case.two",)),
                        replace(self.suite, files=(SourceFile("test_app.py", b"# drift"),))):
            result = assess_approved_request(self.request, self.request, self.target, changed)
            self.assertFalse(result.approval_matched)
            self.assertEqual(result.reason, "bundle-mismatch")

    def test_duplicate_fields_rejected_even_with_matching_pin(self):
        for raw in (b'{"schema_version":1,' + self.raw[1:],
                    self.raw.replace(b'"cpu_millis": 1000', b'"cpu_millis": 1000, "cpu_millis": 1000')):
            with self.subTest(raw=raw), self.assertRaises(ApprovalManifestError):
                load_pinned_approval(raw, trusted_digest=pin(raw))

    def test_unknown_missing_and_invalid_fields_rejected(self):
        changes: tuple[dict[str, Any], ...] = (
            {"schema_version": True}, {"schema_version": 2}, {"expected_cases": False},
            {"expected_cases": 0}, {"extra": "value"}, {"suite_digest": None}, {"policy": {}},
        )
        for change in changes:
            raw = json.dumps({**json.loads(self.raw), **change}).encode("ascii")
            with self.subTest(change=change), self.assertRaises(ApprovalManifestError):
                load_pinned_approval(raw, trusted_digest=pin(raw))
        document = json.loads(self.raw)
        del document["snapshot_digest"]
        raw = json.dumps(document).encode("ascii")
        with self.assertRaises(ApprovalManifestError):
            load_pinned_approval(raw, trusted_digest=pin(raw))

    def test_policy_shape_and_values_are_strict(self):
        changes: tuple[dict[str, Any], ...] = (
            {"extra": 1}, {"cpu_millis": True}, {"pids": 64.0},
            {"memory_mib": 4096}, {"image": "python:latest"}, {"timeout_seconds": 0},
        )
        for change in changes:
            document = json.loads(self.raw)
            document["policy"].update(change)
            raw = json.dumps(document).encode("ascii")
            with self.subTest(change=change), self.assertRaises(ApprovalManifestError):
                load_pinned_approval(raw, trusted_digest=pin(raw))

    def test_malformed_nonascii_or_oversized_manifest(self):
        for raw in (b"", b"{}", b"null", b"[]", b"NaN", b"\xff",
                    b" " * (MAX_MANIFEST_BYTES + 1), b"[" * 2000 + b"]" * 2000):
            with self.subTest(size=len(raw)), self.assertRaises(ApprovalManifestError):
                load_pinned_approval(raw, trusted_digest=pin(raw))

    def test_wrong_types_never_approve(self):
        wrong: Any = {}
        self.assertFalse(assess_approved_request(wrong, self.request, self.target, self.suite).approval_matched)
        self.assertFalse(assess_approved_request(self.request, wrong, self.target, self.suite).approval_matched)
        self.assertFalse(assess_approved_request(self.request, self.request, wrong, self.suite).approval_matched)
        self.assertFalse(assess_pinned_approval(wrong, trusted_digest=self.trusted_pin,
                                               candidate=self.request, target=self.target,
                                               suite=self.suite).approval_matched)
