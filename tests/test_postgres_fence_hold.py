"""Mocked PostgreSQL metadata reader; no physical hold enforcement."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

from codeaudit.domain.fence_evidence import FencePlan
from codeaudit.domain.fence_hold import FenceHoldSnapshot
from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.infrastructure.postgres_fence_hold import (
    PostgresFenceHoldReader, fence_plan_pin,
)


class PostgresFenceHoldTest(unittest.TestCase):
    def setUp(self) -> None:
        self.namespace = "sha256:" + "a" * 64
        previous = WriterEpochRecord(
            WriterEpoch(self.namespace, 1, 1, "node-a", "node-b"), "sha256:" + "b" * 64,
        )
        proposed = WriterEpochRecord(
            WriterEpoch(self.namespace, 2, 2, "node-b", "node-c"), "sha256:" + "c" * 64,
        )
        self.plan = FencePlan(previous, proposed, "sha256:" + "d" * 64, "sha256:" + "e" * 64)
        self.row = (
            self.namespace, self.plan.hold_id, self.plan.resource_pin,
            fence_plan_pin(self.plan), "7", "true", "true", "true", "true",
        )
        self.connection = Mock()
        self.connection.autocommit = False
        self.cursor = self.connection.cursor.return_value
        self.cursor.fetchone.return_value = self.row
        self.connect = Mock(return_value=self.connection)
        self.reader = PostgresFenceHoldReader(self.connect, namespace=self.namespace)

    def test_exact_current_metadata(self) -> None:
        self.assertEqual(self.reader.read(self.plan), FenceHoldSnapshot(
            self.plan, 7, True, True, True, True,
        ))
        query, params = self.cursor.execute.call_args.args
        self.assertEqual(params, (self.namespace, self.plan.hold_id))
        self.assertIn("ORDER BY revision DESC LIMIT 1", query)
        self.assertIn("NOT pg_catalog.pg_is_in_recovery()", query)
        self.assertNotIn("active = true", query)
        self.cursor.close.assert_called_once()
        self.connection.rollback.assert_called_once()
        self.connection.close.assert_called_once()
        self.connection.commit.assert_not_called()

    def test_inactive_latest_metadata_not_hidden(self) -> None:
        self.cursor.fetchone.return_value = (*self.row[:5], "false", *self.row[6:])
        self.assertEqual(self.reader.read(self.plan), FenceHoldSnapshot(
            self.plan, 7, False, True, True, True,
        ))

    def test_pin_binds_all_records(self) -> None:
        for plan in (
            replace(self.plan, hold_id="sha256:" + "f" * 64),
            replace(self.plan, resource_pin="sha256:" + "f" * 64),
            replace(self.plan, previous=replace(self.plan.previous, checkpoint="sha256:" + "f" * 64)),
            replace(self.plan, proposed=replace(self.plan.proposed, checkpoint="sha256:" + "f" * 64)),
        ):
            with self.subTest(plan=plan):
                self.assertNotEqual(fence_plan_pin(plan), self.row[3])

    def test_mismatched_latest_metadata_denied(self) -> None:
        for i in range(4):
            with self.subTest(field=i):
                row = list(self.row)
                row[i] = "sha256:" + "f" * 64
                self.cursor.fetchone.return_value = tuple(row)
                self.assertIsNone(self.reader.read(self.plan))

    def test_invalid_revision_and_controls(self) -> None:
        for i, value in ((4, "07"), (4, "0"), (4, str(2**63)), (4, "invalid"),
                         (5, "t"), (6, "1"), (7, None), (8, True)):
            with self.subTest(field=i, value=value):
                row: list[object] = list(self.row)
                row[i] = value
                self.cursor.fetchone.return_value = tuple(row)
                self.assertIsNone(self.reader.read(self.plan))

    def test_missing_or_malformed_row(self) -> None:
        for row in (None, self.row[:-1], list(self.row)):
            with self.subTest(row=row):
                self.cursor.fetchone.return_value = row
                self.assertIsNone(self.reader.read(self.plan))

    def test_namespace_pinned_before_connect(self) -> None:
        reader = PostgresFenceHoldReader(self.connect, namespace="sha256:" + "f" * 64)
        self.assertIsNone(reader.read(self.plan))
        self.connect.assert_not_called()
        with self.assertRaises(ValueError):
            PostgresFenceHoldReader(self.connect, namespace="invalid")

    def test_autocommit_denied(self) -> None:
        self.connection.autocommit = True
        self.assertIsNone(self.reader.read(self.plan))
        self.connection.cursor.assert_not_called()
        self.connection.close.assert_called_once()

    def test_connection_failure_no_retry(self) -> None:
        self.connect.side_effect = OSError("unavailable")
        self.assertIsNone(self.reader.read(self.plan))
        self.connect.assert_called_once()

    def test_query_failure_denied_with_cleanup(self) -> None:
        self.cursor.execute.side_effect = OSError("unavailable")
        self.assertIsNone(self.reader.read(self.plan))
        self.cursor.close.assert_called_once()
        self.connection.rollback.assert_called_once()
        self.connection.close.assert_called_once()

    def test_cleanup_failure_denies_valid_row(self) -> None:
        for method in (self.connection.rollback, self.connection.close):
            with self.subTest(method=method):
                method.side_effect = OSError("unavailable")
                self.assertIsNone(self.reader.read(self.plan))
                method.side_effect = None
