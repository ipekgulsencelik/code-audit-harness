"""Mocked driver contract; real PostgreSQL migration testing is separate."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

from codeaudit.domain.writer_epoch import WriterEpoch, WriterEpochRecord
from codeaudit.infrastructure.postgres_writer_epoch import (
    PostgresWriterEpochPublisher, PostgresWriterEpochReader,
)


class PostgresWriterEpochTest(unittest.TestCase):
    def setUp(self) -> None:
        self.namespace = "sha256:" + "a" * 64
        self.before = WriterEpochRecord(
            WriterEpoch(self.namespace, 1, 1, "node-a", "node-b"), "sha256:" + "b" * 64,
        )
        self.after = WriterEpochRecord(
            WriterEpoch(self.namespace, 2, 2, "node-b", "node-c"), "sha256:" + "c" * 64,
        )
        self.receipt = (self.namespace, "2", "2", "node-b", "node-c", self.after.checkpoint)
        self.connection = Mock()
        self.connection.autocommit = False
        self.cursor = self.connection.cursor.return_value
        self.connect = Mock(return_value=self.connection)
        self.reader = PostgresWriterEpochReader(self.connect, namespace=self.namespace)
        self.publisher = PostgresWriterEpochPublisher(self.connect, namespace=self.namespace)

    def test_current_record(self) -> None:
        self.cursor.fetchone.return_value = self.receipt
        self.assertEqual(self.reader.current(), self.after)
        self.connection.rollback.assert_called_once()
        self.connection.close.assert_called_once()
        self.connection.commit.assert_not_called()

    def test_wrong_namespace_and_noncanonical_row_denied(self) -> None:
        for row in (
            ("sha256:" + "d" * 64, *self.receipt[1:]),
            (self.namespace, "02", *self.receipt[2:]),
            None,
        ):
            with self.subTest(row=row):
                self.cursor.fetchone.return_value = row
                self.assertIsNone(self.reader.current())

    def test_append_requires_exact_receipt(self) -> None:
        self.cursor.fetchone.return_value = self.receipt
        self.assertTrue(self.publisher.append(self.before, self.after))
        self.assertEqual(self.cursor.execute.call_args.args[1], (
            self.namespace, "1", "1", "node-a", "node-b", self.before.checkpoint,
            "2", "2", "node-b", "node-c", self.after.checkpoint,
        ))
        self.connection.commit.assert_called_once()
        self.connection.close.assert_called_once()

    def test_stale_predecessor_denied(self) -> None:
        self.cursor.fetchone.return_value = None
        self.assertFalse(self.publisher.append(self.before, self.after))
        self.connection.commit.assert_not_called()
        self.connection.rollback.assert_called_once()

    def test_mismatched_checkpoint_receipt_denied(self) -> None:
        self.cursor.fetchone.return_value = (*self.receipt[:-1], self.before.checkpoint)
        self.assertFalse(self.publisher.append(self.before, self.after))
        self.connection.commit.assert_not_called()

    def test_invalid_transitions_denied_before_connect(self) -> None:
        for topology in (
            replace(self.after.topology, epoch=3),
            replace(self.after.topology, timeline=1),
            replace(self.after.topology, primary="node-d"),
            replace(self.after.topology, standby="node-a"),
            replace(self.after.topology, namespace="sha256:" + "d" * 64),
        ):
            with self.subTest(topology=topology):
                self.assertFalse(self.publisher.append(
                    self.before, replace(self.after, topology=topology),
                ))
        self.connect.assert_not_called()

    def test_ambiguous_commit_denied_without_retry(self) -> None:
        self.cursor.fetchone.return_value = self.receipt
        self.connection.commit.side_effect = OSError("lost acknowledgement")
        self.assertFalse(self.publisher.append(self.before, self.after))
        self.connect.assert_called_once()
        self.connection.commit.assert_called_once()

    def test_autocommit_denied(self) -> None:
        self.connection.autocommit = True
        self.assertIsNone(self.reader.current())
        self.assertFalse(self.publisher.append(self.before, self.after))
        self.connection.cursor.assert_not_called()

    def test_connection_failure_denied(self) -> None:
        self.connect.side_effect = OSError("unavailable")
        self.assertIsNone(self.reader.current())
        self.assertFalse(self.publisher.append(self.before, self.after))

    def test_invalid_checkpoint_rejected(self) -> None:
        with self.assertRaises(ValueError):
            replace(self.after, checkpoint="invalid")
