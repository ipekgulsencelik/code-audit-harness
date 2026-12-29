"""Real signatures over synthetic writer views; optional backend supported."""
from __future__ import annotations

from dataclasses import replace
import os
import unittest
from unittest.mock import Mock, patch

from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.domain.wal_continuity import WalCheckpoint, WalNodeSample
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.domain.writer_view import WriterNodeObservation, WriterView
from codeaudit.infrastructure.signed_writer_view import (
    SignedWriterView, SignedWriterViewVerifier, writer_view_message,
)

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    if os.environ.get("CODEAUDIT_REQUIRE_ED25519") == "1":
        raise
    HAS_ED25519 = False
else:
    HAS_ED25519 = True


class SignedWriterBoundaryTest(unittest.TestCase):
    def test_missing_backend_denies_without_exchange(self) -> None:
        checkpoint = WalCheckpoint(123, 2, 100, "sha256:" + "a" * 64)
        expected = WriterEpochRecord(
            WriterEpoch("sha256:" + "b" * 64, 2, 2, "a", "b"), checkpoint.digest(),
        )
        controller, witness, clock = Mock(), Mock(), Mock()
        verifier = SignedWriterViewVerifier(
            controller_key=b"a" * 32, witness_key=b"b" * 32,
            clock=clock, controller=controller, witness=witness,
        )
        with patch.dict("sys.modules", {
            "cryptography": None,
            "cryptography.hazmat.primitives.asymmetric.ed25519": None,
        }):
            self.assertFalse(verifier.assess(expected, checkpoint).evidence_matched)
        controller.assert_not_called()
        witness.assert_not_called()
        clock.read.assert_not_called()

    def test_equal_keys_and_callback_denied(self) -> None:
        callback = Mock()
        for key, witness in ((b"a" * 32, Mock()), (b"b" * 32, callback),
                             (b"short", Mock())):
            with self.subTest(key_length=len(key)), self.assertRaises(ValueError):
                SignedWriterViewVerifier(
                    controller_key=b"a" * 32, witness_key=key,
                    clock=Mock(), controller=callback, witness=witness,
                )


@unittest.skipUnless(HAS_ED25519, "optional Ed25519 backend unavailable")
class SignedWriterViewTest(unittest.TestCase):
    def setUp(self) -> None:
        self.checkpoint = WalCheckpoint(123, 2, 100, "sha256:" + "a" * 64)
        self.expected = WriterEpochRecord(
            WriterEpoch("sha256:" + "b" * 64, 2, 2, "a", "b"), self.checkpoint.digest(),
        )
        self.view = WriterView(
            self.expected, WriterNodeObservation("a", WalNodeSample(123, 2, False, 110)),
            WriterNodeObservation("b", WalNodeSample(123, 2, True, 109, 2, 108)), 100, 110,
        )
        self.controller_key = Ed25519PrivateKey.generate()
        self.witness_key = Ed25519PrivateKey.generate()
        self.clock = Mock()
        self.clock.read.return_value = TrustedTimeWindow(104, 105)
        self.controller = Mock(side_effect=lambda c: self.sign(c, "controller", self.controller_key))
        self.witness = Mock(side_effect=lambda c: self.sign(c, "witness", self.witness_key))
        self.verifier = SignedWriterViewVerifier(
            controller_key=self.controller_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            witness_key=self.witness_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            clock=self.clock, controller=self.controller, witness=self.witness,
        )

    def sign(self, challenge: bytes, role: str, key: Ed25519PrivateKey,
             view: WriterView | None = None) -> SignedWriterView:
        report = SignedWriterView(self.view if view is None else view, bytes(64))
        return replace(report, signature=key.sign(
            writer_view_message(report, role=role, challenge=challenge),
        ))

    def denied(self) -> None:
        result = self.verifier.assess(self.expected, self.checkpoint)
        self.assertFalse(result.evidence_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.admission_authorized)
        self.assertFalse(result.promotion_authorized)

    def test_distinct_valid_samples_never_authorize(self) -> None:
        other = replace(self.view, primary=replace(
            self.view.primary, sample=replace(self.view.primary.sample, flush_lsn=111),
        ))
        self.witness.side_effect = lambda c: self.sign(c, "witness", self.witness_key, other)
        result = self.verifier.assess(self.expected, self.checkpoint)
        self.assertTrue(result.evidence_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.admission_authorized)
        self.assertFalse(result.promotion_authorized)
        self.assertEqual(self.controller.call_args.args, self.witness.call_args.args)

    def test_signature_tampering_denied(self) -> None:
        def tamper(challenge: bytes) -> SignedWriterView:
            report = self.sign(challenge, "witness", self.witness_key)
            return replace(report, view=replace(report.view, expires_at=109))
        self.witness.side_effect = tamper
        self.denied()

    def test_wrong_role_denied(self) -> None:
        self.witness.side_effect = lambda c: self.sign(c, "controller", self.witness_key)
        self.denied()

    def test_wrong_key_denied(self) -> None:
        self.witness.side_effect = lambda c: self.sign(c, "witness", self.controller_key)
        self.denied()

    def test_replayed_controller_denied(self) -> None:
        with patch("codeaudit.infrastructure.signed_writer_view.secrets.token_bytes",
                   side_effect=[b"a" * 32, b"b" * 32]):
            self.assertTrue(self.verifier.assess(self.expected, self.checkpoint).evidence_matched)
            self.controller.side_effect = None
            self.controller.return_value = self.sign(b"a" * 32, "controller", self.controller_key)
            self.denied()
        self.assertEqual(self.witness.call_count, 1)

    def test_signed_stale_authority_denied(self) -> None:
        old = replace(self.expected, topology=replace(self.expected.topology, epoch=1))
        self.witness.side_effect = lambda c: self.sign(
            c, "witness", self.witness_key, replace(self.view, record=old),
        )
        self.denied()

    def test_signed_dual_primary_denied(self) -> None:
        other = replace(self.view, standby=WriterNodeObservation(
            "b", WalNodeSample(123, 2, False, 110),
        ))
        self.witness.side_effect = lambda c: self.sign(c, "witness", self.witness_key, other)
        self.denied()

    def test_time_unavailable_expired_or_future_denied(self) -> None:
        for window in (None, TrustedTimeWindow(109, 110), TrustedTimeWindow(99, 100)):
            with self.subTest(window=window):
                self.clock.read.return_value = window
                self.denied()

    def test_unbound_checkpoint_denied_before_exchange(self) -> None:
        self.checkpoint = replace(self.checkpoint, flush_lsn=101)
        self.denied()
        self.controller.assert_not_called()
        self.witness.assert_not_called()

    def test_missing_controller_denied_without_retry(self) -> None:
        self.controller.side_effect = OSError("unavailable")
        self.denied()
        self.controller.assert_called_once()
        self.witness.assert_not_called()

    def test_missing_witness_denied_without_retry(self) -> None:
        self.witness.side_effect = OSError("unavailable")
        self.denied()
        self.controller.assert_called_once()
        self.witness.assert_called_once()
        self.clock.read.assert_not_called()

    def test_invalid_message_and_signature_shape(self) -> None:
        report = SignedWriterView(self.view, bytes(64))
        for role, challenge in (("other", bytes(32)), ("controller", bytes(31))):
            with self.subTest(role=role), self.assertRaises(ValueError):
                writer_view_message(report, role=role, challenge=challenge)
        with self.assertRaises(ValueError):
            replace(report, signature=bytes(63))
