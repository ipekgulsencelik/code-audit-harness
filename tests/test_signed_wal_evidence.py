"""Real Ed25519 checks over synthetic WAL and history evidence."""
from __future__ import annotations

from dataclasses import replace
import os
import unittest
from unittest.mock import Mock

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:
    if os.environ.get("CODEAUDIT_REQUIRE_ED25519") == "1":
        raise
    HAS_ED25519 = False
else:
    HAS_ED25519 = True

from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.domain.wal_continuity import WalCheckpoint, WalRecoveryObservation
from codeaudit.domain.wal_history import history_digest
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.infrastructure.signed_wal_evidence import (
    SignedWalReport, SignedWalVerifier, wal_signature_message,
)


@unittest.skipUnless(HAS_ED25519, "optional Ed25519 backend unavailable")
class SignedWalEvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        namespace = "sha256:" + "a" * 64
        claims = "sha256:" + "b" * 64
        self.before = WalCheckpoint(123, 1, 100, claims)
        self.after = WalCheckpoint(123, 2, 300, claims)
        self.previous = WriterEpochRecord(
            WriterEpoch(namespace, 1, 1, "a", "b"), self.before.digest(),
        )
        self.proposed = WriterEpochRecord(
            WriterEpoch(namespace, 2, 2, "b", "c"), self.after.digest(),
        )
        self.history = b"1\t0/C8\tfork\n"
        self.report = SignedWalReport(
            WalRecoveryObservation(
                self.previous, self.proposed, 123, 1, 2, 200, 200, 300, 300, claims,
            ), history_digest(2, self.history), 100, 160, bytes(64),
        )
        self.controller_key = Ed25519PrivateKey.generate()
        self.witness_key = Ed25519PrivateKey.generate()
        self.clock = Mock()
        self.clock.read.return_value = TrustedTimeWindow(150, 151)
        self.controller = Mock(side_effect=lambda c: self.sign(c, "controller", self.controller_key))
        self.witness = Mock(side_effect=lambda c: self.sign(c, "witness", self.witness_key))
        self.verifier = SignedWalVerifier(
            controller_key=self.controller_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            witness_key=self.witness_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
            clock=self.clock, controller=self.controller, witness=self.witness,
        )

    def sign(self, challenge: bytes, role: str, key: Ed25519PrivateKey,
             report: SignedWalReport | None = None) -> SignedWalReport:
        report = self.report if report is None else report
        return replace(report, signature=key.sign(
            wal_signature_message(report, role=role, challenge=challenge),
        ))

    def assess(self) -> bool:
        return self.verifier.assess(
            self.previous, self.proposed, before=self.before, after=self.after,
            history=self.history,
        ).evidence_matched

    def test_matching_evidence_never_authorizes(self) -> None:
        result = self.verifier.assess(
            self.previous, self.proposed, before=self.before, after=self.after,
            history=self.history,
        )
        self.assertTrue(result.evidence_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.admission_authorized)

    def test_history_substitution_denied(self) -> None:
        self.history += b"# changed\n"
        self.assertFalse(self.assess())

    def test_signed_disagreement_denied(self) -> None:
        report = replace(self.report, history_pin="sha256:" + "c" * 64)
        self.witness.side_effect = lambda c: self.sign(c, "witness", self.witness_key, report)
        self.assertFalse(self.assess())

    def test_wrong_role_denied(self) -> None:
        self.witness.side_effect = lambda c: self.sign(c, "controller", self.witness_key)
        self.assertFalse(self.assess())

    def test_wrong_key_denied(self) -> None:
        self.witness.side_effect = lambda c: self.sign(c, "witness", self.controller_key)
        self.assertFalse(self.assess())

    def test_replay_denied(self) -> None:
        self.assertTrue(self.assess())
        challenge = self.controller.call_args.args[0]
        self.controller.side_effect = None
        self.controller.return_value = self.sign(challenge, "controller", self.controller_key)
        self.assertFalse(self.assess())

    def test_invalid_time_denied(self) -> None:
        for window in (None, TrustedTimeWindow(159, 160), TrustedTimeWindow(99, 100)):
            with self.subTest(window=window):
                self.clock.read.return_value = window
                self.assertFalse(self.assess())

    def test_even_agreed_durability_gap_denied(self) -> None:
        self.report = replace(self.report, observation=replace(
            self.report.observation, standby_flush_lsn=299,
        ))
        self.assertFalse(self.assess())

    def test_checkpoint_substitution_denied(self) -> None:
        self.before = replace(self.before, flush_lsn=101)
        self.assertFalse(self.assess())

    def test_unavailable_exchange_denied(self) -> None:
        self.controller.side_effect = OSError("unavailable")
        self.assertFalse(self.assess())
        self.controller.assert_called_once()
        self.witness.assert_not_called()

    def test_even_agreed_wrong_fork_denied(self) -> None:
        self.report = replace(self.report, observation=replace(
            self.report.observation, fork_lsn=201, candidate_replay_lsn=201,
        ))
        self.assertFalse(self.assess())
