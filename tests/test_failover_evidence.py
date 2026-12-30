"""Fail-closed recovery evidence contract tests."""
from dataclasses import replace
from typing import Any, cast
import unittest

from codeaudit.application.failover_evidence import assess_failover_evidence
from codeaudit.domain.trust_anchor import MAX_GENERATION
from codeaudit.domain.writer_epoch import RecoveryObservation, WriterEpoch


class FailoverEvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.previous = WriterEpoch("sha256:" + "a" * 64, 4, 2, "node-a", "node-b")
        self.proposed = WriterEpoch(self.previous.namespace, 5, 3, "node-b", "node-c")
        self.checkpoint = "sha256:" + "b" * 64
        self.report = RecoveryObservation(
            self.previous, self.proposed, self.checkpoint,
            True, True, True, True, True, True,
        )

    def test_matching_evidence_never_authorizes_actions(self) -> None:
        result = assess_failover_evidence(
            self.previous, self.proposed, checkpoint=self.checkpoint,
            controller=self.report, witness=replace(self.report),
        )
        self.assertTrue(result.evidence_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.admission_authorized)

    def test_every_recovery_control_is_required(self) -> None:
        for report in (
            replace(self.report, admission_disabled=False),
            replace(self.report, old_primary_fenced=False),
            replace(self.report, claims_reconciled=False),
            replace(self.report, ambiguous_claims_consumed=False),
            replace(self.report, redundancy_restored=False),
            replace(self.report, independent_failure_domains=False),
        ):
            with self.subTest(report=report):
                result = assess_failover_evidence(
                    self.previous, self.proposed, checkpoint=self.checkpoint,
                    controller=report, witness=replace(report),
                )
                self.assertFalse(result.evidence_matched)
                self.assertEqual(result.reason, "recovery-controls-unconfirmed")

    def test_missing_witness_denied(self) -> None:
        result = assess_failover_evidence(
            self.previous, self.proposed, checkpoint=self.checkpoint,
            controller=self.report, witness=None,
        )
        self.assertFalse(result.evidence_matched)

    def test_disagreeing_witness_denied(self) -> None:
        result = assess_failover_evidence(
            self.previous, self.proposed, checkpoint=self.checkpoint,
            controller=self.report, witness=replace(self.report, old_primary_fenced=False),
        )
        self.assertEqual(result.reason, "recovery-evidence-disagrees")

    def test_unbound_checkpoint_denied(self) -> None:
        result = assess_failover_evidence(
            self.previous, self.proposed, checkpoint="sha256:" + "c" * 64,
            controller=self.report, witness=replace(self.report),
        )
        self.assertEqual(result.reason, "recovery-evidence-unbound")

    def test_invalid_transitions_denied_even_with_matching_reports(self) -> None:
        for proposed in (
            replace(self.proposed, namespace="sha256:" + "c" * 64),
            replace(self.proposed, epoch=4),
            replace(self.proposed, epoch=6),
            replace(self.proposed, timeline=2),
            replace(self.proposed, primary="node-d"),
            replace(self.proposed, standby="node-a"),
        ):
            with self.subTest(proposed=proposed):
                report = replace(self.report, proposed=proposed)
                result = assess_failover_evidence(
                    self.previous, proposed, checkpoint=self.checkpoint,
                    controller=report, witness=replace(report),
                )
                self.assertEqual(result.reason, "invalid-recovery-transition")

    def test_epoch_exhaustion_denied(self) -> None:
        previous = replace(self.previous, epoch=MAX_GENERATION)
        proposed = replace(self.proposed, epoch=MAX_GENERATION)
        report = replace(self.report, previous=previous, proposed=proposed)
        result = assess_failover_evidence(
            previous, proposed, checkpoint=self.checkpoint,
            controller=report, witness=replace(report),
        )
        self.assertFalse(result.evidence_matched)

    def test_malformed_topology_rejected(self) -> None:
        # Deliberately malformed inputs exercise runtime domain validation.
        invalid_inputs: tuple[dict[str, Any], ...] = (
            {"epoch": True}, {"epoch": 0}, {"timeline": 0},
            {"timeline": 2**32}, {"primary": "node-b"}, {"standby": ""},
            {"namespace": "wrong"},
        )
        for changes in invalid_inputs:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(self.previous, **changes)

    def test_nonboolean_recovery_flag_rejected(self) -> None:
        with self.assertRaises(ValueError):
            replace(self.report, old_primary_fenced=cast(bool, 1))
