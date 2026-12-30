"""Synthetic physical fence policy regressions; never perform a fence."""
from dataclasses import replace
from typing import cast
import unittest

from codeaudit.application.fence_evidence import assess_fence_evidence
from codeaudit.domain.fence_evidence import FenceObservation, FencePlan
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord


class FenceEvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        namespace = "sha256:" + "a" * 64
        previous = WriterEpochRecord(
            WriterEpoch(namespace, 1, 1, "node-a", "node-b"), "sha256:" + "b" * 64,
        )
        proposed = WriterEpochRecord(
            WriterEpoch(namespace, 2, 2, "node-b", "node-c"), "sha256:" + "c" * 64,
        )
        self.plan = FencePlan(previous, proposed, "sha256:" + "d" * 64, "sha256:" + "e" * 64)
        self.report = FenceObservation(self.plan, True, True, True, 100, 110)
        self.window = TrustedTimeWindow(104, 105)

    def deny(self, witness: FenceObservation | None, reason: str) -> None:
        result = assess_fence_evidence(
            self.plan, window=self.window, controller=self.report, witness=witness,
        )
        self.assertFalse(result.evidence_matched)
        self.assertEqual(result.reason, reason)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.admission_authorized)

    def test_matching_controls_never_authorize(self) -> None:
        result = assess_fence_evidence(
            self.plan, window=self.window, controller=self.report,
            witness=replace(self.report, not_before=103),
        )
        self.assertTrue(result.evidence_matched)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.admission_authorized)

    def test_missing_witness(self) -> None:
        self.deny(None, "fence-observation-unavailable")

    def test_missing_controller(self) -> None:
        result = assess_fence_evidence(
            self.plan, window=self.window, controller=None, witness=self.report,
        )
        self.assertFalse(result.evidence_matched)

    def test_missing_time(self) -> None:
        result = assess_fence_evidence(
            self.plan, window=None, controller=self.report, witness=self.report,
        )
        self.assertFalse(result.evidence_matched)

    def test_wrong_resource(self) -> None:
        plan = replace(self.plan, resource_pin="sha256:" + "f" * 64)
        self.deny(replace(self.report, plan=plan), "fence-plan-mismatch")

    def test_wrong_hold(self) -> None:
        plan = replace(self.plan, hold_id="sha256:" + "f" * 64)
        self.deny(replace(self.report, plan=plan), "fence-plan-mismatch")

    def test_checkpoint_substitution(self) -> None:
        plan = replace(self.plan, proposed=replace(
            self.plan.proposed, checkpoint="sha256:" + "f" * 64,
        ))
        self.deny(replace(self.report, plan=plan), "fence-plan-mismatch")

    def test_any_missing_control_denies(self) -> None:
        for report in (
            replace(self.report, power_off=False),
            replace(self.report, restart_inhibited=False),
            replace(self.report, write_access_revoked=False),
        ):
            with self.subTest(report=report):
                self.deny(report, "fence-controls-unconfirmed")

    def test_expired_or_future_report_denies(self) -> None:
        self.deny(replace(self.report, expires_at=105), "fence-observation-expired")
        self.deny(replace(self.report, not_before=105), "fence-observation-expired")

    def test_old_primary_not_reused(self) -> None:
        proposed = replace(self.plan.proposed, topology=replace(
            self.plan.proposed.topology, standby="node-a",
        ))
        with self.assertRaises(ValueError):
            replace(self.plan, proposed=proposed)

    def test_invalid_transition_denies(self) -> None:
        for topology in (
            replace(self.plan.proposed.topology, epoch=3),
            replace(self.plan.proposed.topology, timeline=1),
            replace(self.plan.proposed.topology, namespace="sha256:" + "f" * 64),
            replace(self.plan.proposed.topology, primary="node-d"),
        ):
            with self.subTest(topology=topology), self.assertRaises(ValueError):
                replace(self.plan, proposed=replace(self.plan.proposed, topology=topology))

    def test_invalid_contract_shapes(self) -> None:
        with self.assertRaises(ValueError):
            replace(self.report, power_off=cast(bool, 1))
        with self.assertRaises(ValueError):
            replace(self.report, expires_at=111)
        with self.assertRaises(ValueError):
            replace(self.plan, resource_pin="node-a")
        with self.assertRaises(ValueError):
            replace(self.plan, hold_id="")
