"""Exercise exact-byte trust pins, registry validation and protected reads."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any
import unittest

from codeaudit.infrastructure.trust_snapshot import (
    MAX_SNAPSHOT_BYTES, load_trust_snapshot, parse_trust_snapshot,
)


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def fixture() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "signers": [{
            "signer_id": "reviewer", "public_key_hex": "a" * 64,
            "not_before": 100, "expires_at": 200, "revoked": False,
        }],
        "approvals": [{
            "digest": "sha256:" + "b" * 64,
            "not_before": 100, "expires_at": 200, "revoked": False,
        }],
    }


def encode(record: dict[str, Any]) -> bytes:
    return json.dumps(record).encode("utf-8")


class TrustSnapshotTest(unittest.TestCase):
    def test_valid_snapshot(self) -> None:
        raw = encode(fixture())
        snapshot = parse_trust_snapshot(raw, expected_digest=digest(raw))
        self.assertEqual(snapshot.digest, digest(raw))
        self.assertEqual(snapshot.signers.active_key("reviewer", now=150), bytes.fromhex("a" * 64))
        self.assertTrue(snapshot.approvals.permits("sha256:" + "b" * 64, now=150))

    def test_changed_bytes_rejected(self) -> None:
        raw = encode(fixture())
        with self.assertRaises(ValueError):
            parse_trust_snapshot(raw + b" ", expected_digest=digest(raw))

    def test_invalid_pin_rejected(self) -> None:
        with self.assertRaises(ValueError):
            parse_trust_snapshot(encode(fixture()), expected_digest="untrusted")

    def test_duplicate_fields_rejected(self) -> None:
        raw = encode(fixture()).replace(b'"revoked": false', b'"revoked": true, "revoked": false')
        with self.assertRaises(ValueError):
            parse_trust_snapshot(raw, expected_digest=digest(raw))

    def test_wrong_shape_rejected(self) -> None:
        cases: tuple[dict[str, Any], ...] = (
            {"schema_version": True}, {"schema_version": 2},
            {"extra": 1}, {"signers": []}, {"approvals": {}},
        )
        for changes in cases:
            record = fixture()
            record.update(changes)
            raw = encode(record)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                parse_trust_snapshot(raw, expected_digest=digest(raw))

    def test_invalid_nested_fields_rejected(self) -> None:
        for changes in ({"public_key_hex": "A" * 64}, {"revoked": 0},
                        {"not_before": True}, {"expires_at": 50}, {"extra": 1}):
            record = fixture()
            record["signers"][0].update(changes)
            raw = encode(record)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                parse_trust_snapshot(raw, expected_digest=digest(raw))

    def test_duplicate_registry_entries_rejected(self) -> None:
        for field in ("signers", "approvals"):
            record = fixture()
            record[field].append(deepcopy(record[field][0]))
            raw = encode(record)
            with self.subTest(field=field), self.assertRaises(ValueError):
                parse_trust_snapshot(raw, expected_digest=digest(raw))

    def test_malformed_and_oversized_bytes_rejected(self) -> None:
        for raw in (b"", b"\xff", b"[", b"[" * 2000, b"x" * (MAX_SNAPSHOT_BYTES + 1)):
            with self.assertRaises(ValueError):
                parse_trust_snapshot(raw, expected_digest=digest(raw))

    def test_revocation_retained(self) -> None:
        record = fixture()
        record["signers"][0]["revoked"] = True
        record["approvals"][0]["revoked"] = True
        raw = encode(record)
        snapshot = parse_trust_snapshot(raw, expected_digest=digest(raw))
        self.assertIsNone(snapshot.signers.active_key("reviewer", now=150))
        self.assertFalse(snapshot.approvals.permits("sha256:" + "b" * 64, now=150))


@unittest.skipUnless(os.name == "posix", "private snapshot requires POSIX")
class ProtectedTrustFileTest(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "trust.json"
        self.raw = encode(fixture())
        self.path.write_bytes(self.raw)
        self.path.chmod(0o400)

    def test_private_file_loads(self) -> None:
        self.assertEqual(load_trust_snapshot(self.path, expected_digest=digest(self.raw)).digest,
                         digest(self.raw))

    def test_missing_file_rejected(self) -> None:
        with self.assertRaises(ValueError):
            load_trust_snapshot(self.path.with_name("missing"), expected_digest=digest(self.raw))

    def test_public_file_rejected(self) -> None:
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            load_trust_snapshot(self.path, expected_digest=digest(self.raw))

    def test_public_parent_rejected(self) -> None:
        self.path.parent.chmod(0o755)
        try:
            with self.assertRaises(ValueError):
                load_trust_snapshot(self.path, expected_digest=digest(self.raw))
        finally:
            self.path.parent.chmod(0o700)

    def test_symlink_rejected(self) -> None:
        alias = self.path.with_name("alias")
        alias.symlink_to(self.path)
        with self.assertRaises(ValueError):
            load_trust_snapshot(alias, expected_digest=digest(self.raw))

    def test_hardlink_rejected(self) -> None:
        alias = self.path.with_name("alias")
        os.link(self.path, alias)
        with self.assertRaises(ValueError):
            load_trust_snapshot(self.path, expected_digest=digest(self.raw))

    def test_fifo_rejected_without_blocking(self) -> None:
        fifo = self.path.with_name("fifo")
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(ValueError):
            load_trust_snapshot(fifo, expected_digest=digest(self.raw))

    def test_relative_path_rejected(self) -> None:
        with self.assertRaises(ValueError):
            load_trust_snapshot(Path("trust.json"), expected_digest=digest(self.raw))
