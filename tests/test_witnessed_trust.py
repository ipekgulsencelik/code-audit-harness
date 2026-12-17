"""Witness orchestration tests with protected real snapshot files."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from codeaudit.domain.trust_anchor import TrustAnchor
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.infrastructure.witnessed_trust import (
    load_temporally_witnessed_trust_snapshot, load_witnessed_trust_snapshot,
)


@unittest.skipUnless(os.name == "posix", "private snapshot requires POSIX")
class WitnessedTrustTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "trust.json"
        raw = json.dumps({
            "schema_version": 2,
            "generation": 7,
            "signers": [{
                "signer_id": "reviewer", "public_key_hex": "a" * 64,
                "not_before": 100, "expires_at": 200, "revoked": False,
            }],
            "approvals": [{
                "digest": "sha256:" + "b" * 64,
                "not_before": 100, "expires_at": 200, "revoked": False,
            }],
        }).encode("utf-8")
        self.path.write_bytes(raw)
        self.path.chmod(0o400)
        self.anchor = TrustAnchor("sha256:" + hashlib.sha256(raw).hexdigest(), 7, 100, 200)
        self.authority = Mock()
        self.witness = Mock()
        self.authority.current.return_value = self.anchor
        self.witness.current.return_value = self.anchor

    def load(self, now: int = 150):
        return load_witnessed_trust_snapshot(
            self.path, authority=self.authority, witness=self.witness, now=now,
        )

    def test_matching_anchors_load(self) -> None:
        snapshot = self.load()
        self.assertEqual(snapshot.digest, self.anchor.digest)
        self.assertEqual(snapshot.generation, 7)
        self.assertEqual(self.authority.current.call_count, 2)
        self.assertEqual(self.witness.current.call_count, 2)

    def test_rolled_back_authority_rejected(self) -> None:
        self.witness.current.return_value = replace(
            self.anchor, generation=8, digest="sha256:" + "c" * 64,
        )
        with self.assertRaises(ValueError):
            self.load()

    def test_stale_witness_rejected(self) -> None:
        self.witness.current.return_value = replace(self.anchor, generation=6)
        with self.assertRaises(ValueError):
            self.load()

    def test_same_generation_different_digest_rejected(self) -> None:
        self.witness.current.return_value = replace(
            self.anchor, digest="sha256:" + "c" * 64,
        )
        with self.assertRaises(ValueError):
            self.load()

    def test_different_validity_rejected(self) -> None:
        self.witness.current.return_value = replace(self.anchor, expires_at=201)
        with self.assertRaises(ValueError):
            self.load()

    def test_unavailable_witness_rejected(self) -> None:
        self.witness.current.side_effect = OSError("offline")
        with self.assertRaises(ValueError):
            self.load()

    def test_missing_authority_rejected(self) -> None:
        self.authority.current.return_value = None
        with self.assertRaises(ValueError):
            self.load()

    def test_same_source_instance_rejected(self) -> None:
        with self.assertRaises(ValueError):
            load_witnessed_trust_snapshot(
                self.path, authority=self.authority, witness=self.authority, now=150,
            )
        self.authority.current.assert_not_called()

    def test_expired_anchor_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.load(now=200)

    def test_rotation_during_read_rejected(self) -> None:
        rotated = replace(self.anchor, generation=8, digest="sha256:" + "c" * 64)
        self.authority.current.side_effect = [self.anchor, rotated]
        self.witness.current.side_effect = [self.anchor, rotated]
        with self.assertRaises(ValueError):
            self.load()

    def test_missing_second_witness_read_rejected(self) -> None:
        self.witness.current.side_effect = [self.anchor, None]
        with self.assertRaises(ValueError):
            self.load()

    def test_matching_anchors_do_not_bypass_file_integrity(self) -> None:
        self.path.chmod(0o600)
        self.path.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.load()

    def test_temporal_validity(self) -> None:
        clock = Mock()
        clock.read.side_effect = [TrustedTimeWindow(150, 151), TrustedTimeWindow(152, 153)]
        result = load_temporally_witnessed_trust_snapshot(
            self.path, authority=self.authority, witness=self.witness, clock=clock,
        )
        self.assertEqual(result.generation, 7)
        self.assertEqual(clock.read.call_count, 2)

    def test_temporal_uncertainty_crosses_expiry(self) -> None:
        clock = Mock()
        clock.read.return_value = TrustedTimeWindow(198, 200)
        with self.assertRaises(ValueError):
            load_temporally_witnessed_trust_snapshot(
                self.path, authority=self.authority, witness=self.witness, clock=clock,
            )

    def test_temporal_expiry_during_read(self) -> None:
        clock = Mock()
        clock.read.side_effect = [TrustedTimeWindow(198, 199), TrustedTimeWindow(199, 200)]
        with self.assertRaises(ValueError):
            load_temporally_witnessed_trust_snapshot(
                self.path, authority=self.authority, witness=self.witness, clock=clock,
            )

    def test_temporal_clock_regression(self) -> None:
        clock = Mock()
        clock.read.side_effect = [TrustedTimeWindow(150, 151), TrustedTimeWindow(149, 150)]
        with self.assertRaises(ValueError):
            load_temporally_witnessed_trust_snapshot(
                self.path, authority=self.authority, witness=self.witness, clock=clock,
            )

    def test_temporal_missing_clock_denied(self) -> None:
        clock = Mock()
        clock.read.return_value = None
        with self.assertRaises(ValueError):
            load_temporally_witnessed_trust_snapshot(
                self.path, authority=self.authority, witness=self.witness, clock=clock,
            )
        self.authority.current.assert_not_called()

    def test_temporal_witness_change_denied(self) -> None:
        clock = Mock()
        clock.read.return_value = TrustedTimeWindow(150, 151)
        self.witness.current.side_effect = [
            self.anchor, replace(self.anchor, generation=8),
        ]
        with self.assertRaises(ValueError):
            load_temporally_witnessed_trust_snapshot(
                self.path, authority=self.authority, witness=self.witness, clock=clock,
            )
