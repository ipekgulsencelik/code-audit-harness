"""Synthetic writer-view consistency tests; no production authorization."""
from dataclasses import replace
from typing import cast
import unittest

from codeaudit.application.writer_view import assess_writer_views
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.domain.wal_continuity import WalCheckpoint, WalNodeSample
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.domain.writer_view import WriterNodeObservation, WriterView


class WriterViewTest(unittest.TestCase):
    def setUp(self) -> None:
        self.checkpoint = WalCheckpoint(123, 2, 100, "sha256:" + "a" * 64)
        self.expected = WriterEpochRecord(
            WriterEpoch("sha256:" + "b" * 64, 2, 2, "node-b", "node-c"),
            self.checkpoint.digest(),
        )
        self.window = TrustedTimeWindow(104, 105)
        self.primary = WriterNodeObservation("node-b", WalNodeSample(123, 2, False, 110))
        self.standby = WriterNodeObservation("node-c", WalNodeSample(123, 2, True, 109, 2, 108))
        self.view = WriterView(self.expected, self.primary, self.standby, 100, 110)

    def check(self, witness: WriterView | None, reason: str) -> None:
        result = assess_writer_views(
            self.expected, self.checkpoint, window=self.window,
            controller=self.view, witness=witness,
        )
        self.assertFalse(result.evidence_matched)
        self.assertEqual(result.reason, reason)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.admission_authorized)
        self.assertFalse(result.promotion_authorized)

    def test_matching_views_only_evidence(self) -> None:
        other = replace(self.view, primary=replace(
            self.primary, sample=replace(self.primary.sample, flush_lsn=111),
        ))
        result = assess_writer_views(
            self.expected, self.checkpoint, window=self.window,
            controller=self.view, witness=other,
        )
        self.assertTrue(result.evidence_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.admission_authorized)
        self.assertFalse(result.promotion_authorized)

    def test_missing_witness_denied(self) -> None:
        self.check(None, "writer-view-unavailable")

    def test_missing_controller_denied(self) -> None:
        result = assess_writer_views(
            self.expected, self.checkpoint, window=self.window,
            controller=None, witness=self.view,
        )
        self.assertFalse(result.evidence_matched)

    def test_stale_epoch_denied(self) -> None:
        record = replace(self.expected, topology=replace(self.expected.topology, epoch=1))
        self.check(replace(self.view, record=record), "writer-authority-mismatch")

    def test_same_epoch_conflicting_primary_denied(self) -> None:
        record = replace(self.expected, topology=replace(
            self.expected.topology, primary="node-a",
        ))
        self.check(replace(self.view, record=record), "writer-authority-mismatch")

    def test_dual_primary_denied(self) -> None:
        node = replace(self.standby, sample=WalNodeSample(123, 2, False, 110))
        self.check(replace(self.view, standby=node), "writer-role-conflict")

    def test_dual_standby_denied(self) -> None:
        node = replace(self.primary, sample=self.standby.sample)
        self.check(replace(self.view, primary=node), "writer-role-conflict")

    def test_endpoint_substitution_denied(self) -> None:
        self.check(replace(self.view, standby=replace(self.standby, node="node-a")),
                   "writer-endpoint-mismatch")

    def test_cluster_mismatch_denied(self) -> None:
        node = replace(self.standby, sample=replace(self.standby.sample, system_identifier=124))
        self.check(replace(self.view, standby=node), "writer-cluster-mismatch")

    def test_checkpoint_and_receiver_timelines_denied(self) -> None:
        for sample in (replace(self.standby.sample, checkpoint_timeline=1),
                       replace(self.standby.sample, receiver_timeline=3)):
            with self.subTest(sample=sample):
                self.check(replace(self.view, standby=replace(self.standby, sample=sample)),
                           "writer-timeline-mismatch")

    def test_flush_and_replay_gaps_denied(self) -> None:
        for sample in (replace(self.standby.sample, flush_lsn=99),
                       replace(self.standby.sample, replay_lsn=99)):
            with self.subTest(sample=sample):
                self.check(replace(self.view, standby=replace(self.standby, sample=sample)),
                           "writer-checkpoint-gap")
        self.check(replace(self.view, primary=replace(
            self.primary, sample=replace(self.primary.sample, flush_lsn=99),
        )), "writer-checkpoint-gap")

    def test_expiry_and_future_views_denied(self) -> None:
        self.check(replace(self.view, expires_at=105), "writer-view-expired")
        self.check(replace(self.view, not_before=105), "writer-view-expired")

    def test_missing_time_and_unbound_checkpoint_denied(self) -> None:
        for checkpoint, window in (
            (self.checkpoint, None), (replace(self.checkpoint, flush_lsn=101), self.window),
        ):
            with self.subTest(checkpoint=checkpoint, window=window):
                result = assess_writer_views(
                    self.expected, checkpoint, window=window,
                    controller=self.view, witness=self.view,
                )
                self.assertFalse(result.evidence_matched)

    def test_invalid_view_validity_and_node_identity(self) -> None:
        with self.assertRaises(ValueError):
            replace(self.view, expires_at=111)
        with self.assertRaises(ValueError):
            replace(self.view, not_before=cast(int, True))
        with self.assertRaises(ValueError):
            replace(self.primary, node="../node")
