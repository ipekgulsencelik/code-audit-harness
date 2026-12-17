"""External hold read-back contract tests; synthetic provider only."""
from dataclasses import replace
from typing import cast
import unittest
from unittest.mock import Mock

from codeaudit.application.failover_evidence import FailoverAssessment
from codeaudit.application.fence_hold import FenceHoldMonitor
from codeaudit.domain.fence_evidence import FencePlan
from codeaudit.domain.fence_hold import FenceHoldSnapshot
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord


class FenceHoldMonitorTest(unittest.TestCase):
    def setUp(self) -> None:
        namespace = "sha256:" + "a" * 64
        previous = WriterEpochRecord(
            WriterEpoch(namespace, 1, 1, "node-a", "node-b"), "sha256:" + "b" * 64,
        )
        proposed = WriterEpochRecord(
            WriterEpoch(namespace, 2, 2, "node-b", "node-c"), "sha256:" + "c" * 64,
        )
        self.plan = FencePlan(previous, proposed, "sha256:" + "d" * 64, "sha256:" + "e" * 64)
        self.snapshot = FenceHoldSnapshot(self.plan, 7, True, True, True, True)
        self.reader = Mock()
        self.reader.read.return_value = self.snapshot
        self.verifier = Mock()
        self.verifier.assess.return_value = FailoverAssessment(True, "fence-evidence-only")
        self.monitor = FenceHoldMonitor(self.reader, self.verifier)

    def deny(self, reason: str) -> None:
        result = self.monitor.assess(self.plan)
        self.assertFalse(result.evidence_matched)
        self.assertEqual(result.reason, reason)
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.admission_authorized)
        self.assertFalse(result.promotion_authorized)

    def test_stable_hold_never_authorizes(self) -> None:
        events: list[str] = []

        def read(plan: FencePlan) -> FenceHoldSnapshot:
            self.assertEqual(plan, self.plan)
            events.append("read")
            return self.snapshot

        def verify(plan: FencePlan) -> FailoverAssessment:
            self.assertEqual(plan, self.plan)
            events.append("verify")
            return FailoverAssessment(True, "fence-evidence-only")

        self.reader.read.side_effect = read
        self.verifier.assess.side_effect = verify
        result = self.monitor.assess(self.plan)
        self.assertEqual(events, ["read", "verify", "read"])
        self.assertTrue(result.evidence_matched)
        self.assertEqual(result.reason, "fence-hold-evidence-only")
        self.assertFalse(result.execution_authorized)
        self.assertFalse(result.promotion_authorized)
        self.assertFalse(result.admission_authorized)

    def test_missing_or_inactive_hold_denied_before_verification(self) -> None:
        for snapshot in (None, replace(self.snapshot, active=False)):
            with self.subTest(snapshot=snapshot):
                self.reader.read.return_value = snapshot
                self.deny("fence-hold-unconfirmed")
        self.verifier.assess.assert_not_called()

    def test_wrong_resource_or_hold(self) -> None:
        for plan in (
            replace(self.plan, resource_pin="sha256:" + "f" * 64),
            replace(self.plan, hold_id="sha256:" + "f" * 64),
            replace(self.plan, proposed=replace(self.plan.proposed, checkpoint="sha256:" + "f" * 64)),
        ):
            with self.subTest(plan=plan):
                self.reader.read.return_value = replace(self.snapshot, plan=plan)
                self.deny("fence-hold-unconfirmed")
        self.verifier.assess.assert_not_called()

    def test_incomplete_controls(self) -> None:
        for snapshot in (
            replace(self.snapshot, power_off=False),
            replace(self.snapshot, restart_inhibited=False),
            replace(self.snapshot, write_access_revoked=False),
        ):
            with self.subTest(snapshot=snapshot):
                self.reader.read.return_value = snapshot
                self.deny("fence-hold-unconfirmed")
        self.verifier.assess.assert_not_called()

    def test_released_or_unavailable_after_verification(self) -> None:
        for snapshot in (None, replace(self.snapshot, active=False)):
            with self.subTest(snapshot=snapshot):
                self.reader.read.side_effect = [self.snapshot, snapshot]
                self.deny("fence-hold-changed")

    def test_revision_change_even_with_same_controls(self) -> None:
        for revision in (6, 8):
            with self.subTest(revision=revision):
                self.reader.read.side_effect = [
                    self.snapshot, replace(self.snapshot, revision=revision),
                ]
                self.deny("fence-hold-changed")

    def test_control_or_plan_change_after_verification(self) -> None:
        for snapshot in (
            replace(self.snapshot, restart_inhibited=False),
            replace(self.snapshot, plan=replace(self.plan, hold_id="sha256:" + "f" * 64)),
        ):
            with self.subTest(snapshot=snapshot):
                self.reader.read.side_effect = [self.snapshot, snapshot]
                self.deny("fence-hold-changed")

    def test_verifier_denial_or_wrong_result(self) -> None:
        for result in (
            FailoverAssessment(False, "fence-signature-unverified"),
            FailoverAssessment(True, "writer-views-evidence-only"),
            True,
        ):
            with self.subTest(result=result):
                self.reader.read.reset_mock()
                self.verifier.assess.return_value = result
                self.deny("fence-hold-evidence-unverified")
                self.reader.read.assert_called_once_with(self.plan)

    def test_reader_failure_no_retry(self) -> None:
        self.reader.read.side_effect = OSError("unavailable")
        self.deny("fence-hold-unavailable")
        self.reader.read.assert_called_once_with(self.plan)
        self.verifier.assess.assert_not_called()

    def test_second_reader_failure_no_retry(self) -> None:
        self.reader.read.side_effect = [self.snapshot, OSError("unavailable")]
        self.deny("fence-hold-unavailable")
        self.assertEqual(self.reader.read.call_count, 2)
        self.verifier.assess.assert_called_once_with(self.plan)

    def test_verifier_failure_no_retry(self) -> None:
        self.verifier.assess.side_effect = OSError("unavailable")
        self.deny("fence-hold-unavailable")
        self.reader.read.assert_called_once_with(self.plan)
        self.verifier.assess.assert_called_once_with(self.plan)

    def test_invalid_plan_no_exchange(self) -> None:
        self.assertFalse(self.monitor.assess(cast(FencePlan, None)).evidence_matched)
        self.reader.read.assert_not_called()
        self.verifier.assess.assert_not_called()

    def test_invalid_snapshot_shape(self) -> None:
        for revision in (0, True, 2**64):
            with self.subTest(revision=revision), self.assertRaises(ValueError):
                replace(self.snapshot, revision=revision)
        with self.assertRaises(ValueError):
            replace(self.snapshot, active=cast(bool, 1))
