"""Pinned trust registry validation using only independently supplied bytes."""
from dataclasses import asdict
import hashlib
import json
from typing import Any
import unittest
from unittest.mock import patch

from codeaudit.application.bundle_integrity import suite_digest, target_digest
from codeaudit.domain.approval_trust import ApprovalPin, ApprovalTrustStore, MAX_APPROVAL_PINS
from codeaudit.domain.isolated_bundle import TargetBundle, TestSuiteBundle
from codeaudit.domain.isolated_tests import IsolatedTestRequest
from codeaudit.domain.ports import SourceFile
from codeaudit.domain.sandbox import SandboxPolicy
from codeaudit.infrastructure.approval_registry import (
    ApprovalRegistryError, MAX_REGISTRY_BYTES, load_pinned_registry,
)
from codeaudit.infrastructure.registered_approval import assess_registered_approval


def pin(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def encode(document: object) -> bytes:
    return json.dumps(document, separators=(",", ":")).encode("ascii")


class ApprovalRegistryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.target = TargetBundle((SourceFile("app.py", b"value = 1\n"),))
        self.suite = TestSuiteBundle((SourceFile("test_app.py", b"# fixture"),), ("case.one",))
        self.request = IsolatedTestRequest(
            SandboxPolicy("docker.io/library/python@sha256:" + "a" * 64),
            target_digest(self.target), suite_digest(self.suite), 1,
        )
        self.manifest = encode({"schema_version": 1, **asdict(self.request)})
        self.entry = {"digest": pin(self.manifest), "not_before": 100,
                      "expires_at": 200, "revoked": False}
        self.raw = encode({"schema_version": 1, "pins": [self.entry]})
        self.trusted_digest = pin(self.raw)

    def load(self, raw: bytes) -> ApprovalTrustStore:
        return load_pinned_registry(raw, trusted_digest=pin(raw))

    def test_valid_registry_entry(self) -> None:
        store = load_pinned_registry(self.raw, trusted_digest=self.trusted_digest)
        self.assertEqual(store, ApprovalTrustStore((ApprovalPin(pin(self.manifest), 100, 200),)))

    def test_byte_drift_rejected_before_decoding(self) -> None:
        with patch("codeaudit.infrastructure.approval_registry.json.loads") as parser:
            with self.assertRaisesRegex(ApprovalRegistryError, "digest mismatch"):
                load_pinned_registry(self.raw + b"\n", trusted_digest=self.trusted_digest)
            parser.assert_not_called()

    def test_candidate_cannot_replace_pinned_revocation(self) -> None:
        revoked = encode({"schema_version": 1, "pins": [{**self.entry, "revoked": True}]})
        with self.assertRaises(ApprovalRegistryError):
            load_pinned_registry(self.raw, trusted_digest=pin(revoked))

    def test_invalid_trust_anchors(self) -> None:
        invalid: tuple[Any, ...] = (None, True, "", "sha256:" + "A" * 64,
                                    "sha256:" + "a" * 63, self.trusted_digest + "\n")
        for digest in invalid:
            with self.subTest(digest=digest), self.assertRaises(ApprovalRegistryError):
                load_pinned_registry(self.raw, trusted_digest=digest)

    def test_duplicate_object_keys_rejected_including_escaped_aliases(self) -> None:
        duplicates = (b'{"schema_version":1,' + self.raw[1:],
                      self.raw.replace(b'"revoked":false', b'"revoked":false,"revok\\u0065d":true'))
        for raw in duplicates:
            with self.subTest(raw=raw), self.assertRaises(ApprovalRegistryError):
                self.load(raw)

    def test_schema_shape_version_and_count(self) -> None:
        invalid: tuple[object, ...] = (
            None, {}, [], {"schema_version": 1}, {"schema_version": True, "pins": [self.entry]},
            {"schema_version": 2, "pins": [self.entry]},
            {"schema_version": 1, "pins": []}, {"schema_version": 1, "pins": self.entry},
            {"schema_version": 1, "pins": [self.entry], "extra": 0},
            {"schema_version": 1, "pins": [self.entry] * (MAX_APPROVAL_PINS + 1)},
        )
        for document in invalid:
            with self.subTest(kind=type(document)), self.assertRaises(ApprovalRegistryError):
                self.load(encode(document))

    def test_entry_fields_and_types(self) -> None:
        invalid: tuple[dict[str, Any], ...] = (
            {}, {**self.entry, "extra": 0}, {**self.entry, "digest": "bad"},
            {**self.entry, "not_before": True}, {**self.entry, "not_before": -1},
            {**self.entry, "expires_at": 100}, {**self.entry, "expires_at": 200.0},
            {**self.entry, "revoked": 0}, {**self.entry, "revoked": "false"},
            {k: v for k, v in self.entry.items() if k != "revoked"},
        )
        for entry in invalid:
            with self.subTest(entry=entry), self.assertRaises(ApprovalRegistryError):
                self.load(encode({"schema_version": 1, "pins": [entry]}))

    def test_duplicate_digest_rejected(self) -> None:
        raw = encode({"schema_version": 1, "pins": [self.entry, {**self.entry, "revoked": True}]})
        with self.assertRaises(ApprovalRegistryError):
            self.load(raw)

    def test_registry_maximum_entry_count_accepted(self) -> None:
        entries = [{**self.entry, "digest": "sha256:" + f"{i:064x}"} for i in range(MAX_APPROVAL_PINS)]
        store = self.load(encode({"schema_version": 1, "pins": entries}))
        self.assertEqual(len(store.pins), MAX_APPROVAL_PINS)

    def test_malformed_registry_rejected_with_valid_digest(self) -> None:
        for raw in (b"", b"{}", b"NaN", b"\xff", b" " * (MAX_REGISTRY_BYTES + 1),
                    b"[" * 2000 + b"]" * 2000, self.raw + b"{}"):
            with self.subTest(size=len(raw)), self.assertRaises(ApprovalRegistryError):
                self.load(raw)

    def test_valid_loaded_registry_matches_but_never_authorizes(self) -> None:
        store = self.load(self.raw)
        result = assess_registered_approval(self.manifest, store=store, now=150,
                                            candidate=self.request, target=self.target, suite=self.suite)
        self.assertTrue(result.approval_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.runtime_verified)
        self.assertFalse(result.quality_gate_passed)

    def test_loaded_registry_preserves_expiry_revocation_and_manifest_binding(self) -> None:
        revoked = self.load(encode({"schema_version": 1, "pins": [{**self.entry, "revoked": True}]}))
        active = self.load(self.raw)
        for store, now, raw in ((revoked, 150, self.manifest), (active, 200, self.manifest),
                                (active, 99, self.manifest), (active, 150, self.manifest + b"\n")):
            result = assess_registered_approval(raw, store=store, now=now, candidate=self.request,
                                                target=self.target, suite=self.suite)
            self.assertFalse(result.approval_matched)
            self.assertFalse(result.execution_authorized)
