"""WAL consistency tests with synthetic, not authenticated, observations."""
from dataclasses import replace
from typing import Any
import unittest

from codeaudit.application.wal_continuity import assess_wal_continuity
from codeaudit.domain.wal_continuity import WalCheckpoint, WalRecoveryObservation, parse_lsn
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord


class WalContinuityTest(unittest.TestCase):
    def setUp(self) -> None:
        namespace = "sha256:" + "a" * 64
        claims = "sha256:" + "b" * 64
        self.before = WalCheckpoint(123, 4, parse_lsn("1/100"), claims)
        self.after = WalCheckpoint(123, 7, parse_lsn("1/300"), claims)
        self.previous = WriterEpochRecord(
            WriterEpoch(namespace, 1, 4, "node-a", "node-b"), self.before.digest(),
        )
        self.proposed = WriterEpochRecord(
            WriterEpoch(namespace, 2, 7, "node-b", "node-c"), self.after.digest(),
        )
        self.observation = WalRecoveryObservation(
            self.previous, self.proposed, 123, 4, 7, parse_lsn("1/200"),
            parse_lsn("1/200"), parse_lsn("1/300"), parse_lsn("1/400"), claims,
        )

    def assess(self, observation: WalRecoveryObservation | None) -> str:
        return assess_wal_continuity(
            self.previous, self.proposed, before=self.before, after=self.after,
            observation=observation,
        ).reason

    def test_matching_evidence_never_authorizes(self) -> None:
        result = assess_wal_continuity(
            self.previous, self.proposed, before=self.before, after=self.after,
            observation=self.observation,
        )
        self.assertTrue(result.evidence_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.admission_authorized)

    def test_missing_observation_denied(self) -> None:
        self.assertEqual(self.assess(None), "wal-evidence-unavailable")

    def test_wrong_cluster_or_lineage_denied(self) -> None:
        for observation in (
            replace(self.observation, system_identifier=124),
            replace(self.observation, parent_timeline=3),
            replace(self.observation, child_timeline=8),
        ):
            with self.subTest(observation=observation):
                self.assertEqual(self.assess(observation), "wal-lineage-mismatch")

    def test_fork_before_checkpoint_denied(self) -> None:
        observation = replace(
            self.observation, fork_lsn=parse_lsn("1/FF"), candidate_replay_lsn=parse_lsn("1/FF"),
        )
        self.assertEqual(self.assess(observation), "wal-fork-or-replay-gap")

    def test_candidate_replay_gap_denied(self) -> None:
        observation = replace(self.observation, candidate_replay_lsn=parse_lsn("1/1FF"))
        self.assertEqual(self.assess(observation), "wal-fork-or-replay-gap")

    def test_fork_beyond_new_checkpoint_denied(self) -> None:
        observation = replace(
            self.observation, fork_lsn=parse_lsn("1/301"), candidate_replay_lsn=parse_lsn("1/301"),
        )
        self.assertEqual(self.assess(observation), "wal-fork-or-replay-gap")

    def test_each_durable_copy_required(self) -> None:
        for observation in (
            replace(self.observation, primary_flush_lsn=parse_lsn("1/2FF")),
            replace(self.observation, standby_flush_lsn=parse_lsn("1/2FF")),
        ):
            with self.subTest(observation=observation):
                self.assertEqual(self.assess(observation), "wal-durability-gap")

    def test_claim_inventory_mismatch_denied(self) -> None:
        observation = replace(self.observation, claims_digest="sha256:" + "c" * 64)
        self.assertEqual(self.assess(observation), "wal-claims-mismatch")

    def test_checkpoint_substitution_denied(self) -> None:
        self.before = replace(self.before, flush_lsn=parse_lsn("1/101"))
        self.assertEqual(self.assess(self.observation), "wal-checkpoint-unbound")

    def test_invalid_epoch_transition_denied(self) -> None:
        self.proposed = replace(
            self.proposed, topology=replace(self.proposed.topology, epoch=3),
        )
        self.assertEqual(self.assess(self.observation), "invalid-wal-transition")

    def test_lsn_bounds_and_format(self) -> None:
        self.assertEqual(parse_lsn("FFFFFFFF/FFFFFFFF"), 2**64 - 1)
        self.assertEqual(parse_lsn("1/0"), 2**32)
        for value in ("", "1", "1/100000000", "-1/0", "1/0x1", "1/abc"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_lsn(value)

    def test_malformed_checkpoint_rejected(self) -> None:
        changes: tuple[dict[str, Any], ...] = (
            {"system_identifier": True}, {"timeline": 0}, {"flush_lsn": 0},
            {"flush_lsn": 2**64}, {"claims_digest": "bad"},
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(self.before, **change)
