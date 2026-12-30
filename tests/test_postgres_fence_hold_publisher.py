"""Mocked controlled publication; actual PostgreSQL role tests are separate."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

from codeaudit.domain.fence_evidence import FencePlan
from codeaudit.domain.fence_hold import FenceHoldSnapshot
from codeaudit.domain.trust_anchor import MAX_GENERATION
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.infrastructure.postgres_fence_hold import (
    PostgresFenceHoldPublisher, fence_plan_pin,
)


class PostgresFenceHoldPublisherTest(unittest.TestCase):
    def setUp(self) -> None:
        self.namespace = "sha256:" + "a" * 64
        previous = WriterEpochRecord(
            WriterEpoch(self.namespace, 1, 1, "node-a", "node-b"), "sha256:" + "b" * 64,
        )
        proposed = WriterEpochRecord(
            WriterEpoch(self.namespace, 2, 2, "node-b", "node-c"), "sha256:" + "c" * 64,
        )
        self.plan = FencePlan(previous, proposed, "sha256:" + "d" * 64, "sha256:" + "e" * 64)
        self.before = FenceHoldSnapshot(self.plan, 7, True, True, True, True)
        self.after = replace(self.before, revision=8, restart_inhibited=False)
        self.identity = (
            self.namespace, self.plan.hold_id, self.plan.resource_pin, fence_plan_pin(self.plan),
        )
        self.receipt = (*self.identity, "8", "true", "true", "false", "true")
        self.connection = Mock()
        self.connection.autocommit = False
        self.cursor = self.connection.cursor.return_value
        self.cursor.fetchone.return_value = self.receipt
        self.connect = Mock(return_value=self.connection)
        self.publisher = PostgresFenceHoldPublisher(self.connect, namespace=self.namespace)

    def test_exact_successor_commits(self) -> None:
        self.assertTrue(self.publisher.append(self.before, self.after))
        self.assertEqual(self.cursor.execute.call_args.args[1], (
            *self.identity, "7", "true", "true", "true", "true",
            "8", "true", "true", "false", "true",
        ))
        self.connection.commit.assert_called_once()
        self.connection.close.assert_called_once()
        self.connection.rollback.assert_not_called()

    def test_terminal_release_metadata_can_be_recorded(self) -> None:
        released = replace(self.after, active=False)
        self.cursor.fetchone.return_value = (*self.receipt[:5], "false", *self.receipt[6:])
        self.assertTrue(self.publisher.append(self.before, released))

    def test_inactive_hold_cannot_reactivate(self) -> None:
        self.assertFalse(self.publisher.append(replace(self.before, active=False), self.after))
        self.connect.assert_not_called()

    def test_invalid_revision_or_identity_denied_before_io(self) -> None:
        for snapshot in (
            replace(self.after, revision=7),
            replace(self.after, revision=9),
            replace(self.after, plan=replace(self.plan, hold_id="sha256:" + "f" * 64)),
            replace(self.after, plan=replace(self.plan, resource_pin="sha256:" + "f" * 64)),
            replace(self.after, plan=replace(
                self.plan, proposed=replace(self.plan.proposed, checkpoint="sha256:" + "f" * 64),
            )),
        ):
            with self.subTest(snapshot=snapshot):
                self.assertFalse(self.publisher.append(self.before, snapshot))
        self.assertFalse(self.publisher.append(
            replace(self.before, revision=MAX_GENERATION), self.after,
        ))
        self.connect.assert_not_called()

    def test_wrong_namespace_before_io(self) -> None:
        publisher = PostgresFenceHoldPublisher(self.connect, namespace="sha256:" + "f" * 64)
        self.assertFalse(publisher.append(self.before, self.after))
        self.connect.assert_not_called()
        with self.assertRaises(ValueError):
            PostgresFenceHoldPublisher(self.connect, namespace="invalid")

    def test_stale_or_conflicting_predecessor_no_commit(self) -> None:
        self.cursor.fetchone.return_value = None
        self.assertFalse(self.publisher.append(self.before, self.after))
        self.connection.rollback.assert_called_once()
        self.connection.commit.assert_not_called()

    def test_mismatched_receipt_no_commit(self) -> None:
        for receipt in (
            (*self.receipt[:4], "9", *self.receipt[5:]),
            (*self.receipt[:-1], "false"),
            (*self.receipt[:3], "sha256:" + "f" * 64, *self.receipt[4:]),
        ):
            with self.subTest(receipt=receipt):
                self.cursor.fetchone.return_value = receipt
                self.assertFalse(self.publisher.append(self.before, self.after))
        self.connection.commit.assert_not_called()

    def test_ambiguous_commit_no_retry(self) -> None:
        self.connection.commit.side_effect = OSError("lost acknowledgement")
        self.assertFalse(self.publisher.append(self.before, self.after))
        self.connection.commit.assert_called_once()
        self.connect.assert_called_once()

    def test_query_failure_no_retry(self) -> None:
        self.cursor.execute.side_effect = OSError("unavailable")
        self.assertFalse(self.publisher.append(self.before, self.after))
        self.cursor.close.assert_called_once()
        self.connection.rollback.assert_called_once()
        self.connection.close.assert_called_once()
        self.connection.commit.assert_not_called()

    def test_autocommit_denied(self) -> None:
        self.connection.autocommit = True
        self.assertFalse(self.publisher.append(self.before, self.after))
        self.connection.cursor.assert_not_called()
        self.connection.close.assert_called_once()

    def test_connection_failure_no_retry(self) -> None:
        self.connect.side_effect = OSError("unavailable")
        self.assertFalse(self.publisher.append(self.before, self.after))
        self.connect.assert_called_once()
