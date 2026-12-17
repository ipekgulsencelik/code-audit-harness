"""Driver contract tests; live PostgreSQL evidence is a separate requirement."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

from codeaudit.domain.trust_anchor import TrustAnchor
from codeaudit.infrastructure.postgres_trust_authority import (
    PostgresTrustPublisher, PostgresTrustReader,
)


class PostgresTrustAuthorityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.previous = TrustAnchor("sha256:" + "a" * 64, 1, 100, 200)
        self.proposed = TrustAnchor("sha256:" + "b" * 64, 2, 100, 300)
        self.connection = Mock()
        self.connection.autocommit = False
        self.cursor = self.connection.cursor.return_value
        self.connect = Mock(return_value=self.connection)
        self.reader = PostgresTrustReader(self.connect)
        self.publisher = PostgresTrustPublisher(self.connect)

    def test_current_anchor(self) -> None:
        self.cursor.fetchone.return_value = (self.previous.digest, "1", "100", "200")
        self.assertEqual(self.reader.current(), self.previous)
        self.connection.rollback.assert_called_once()
        self.connection.commit.assert_not_called()
        self.connection.close.assert_called_once()

    def test_missing_current_anchor(self) -> None:
        self.cursor.fetchone.return_value = None
        self.assertIsNone(self.reader.current())

    def test_corrupt_current_anchor(self) -> None:
        for row in (("bad", "1", "100", "200"), (self.previous.digest, "0", "100", "200"),
                    (self.previous.digest, "1", "200", "100"), ("incomplete",)):
            self.cursor.fetchone.return_value = row
            with self.subTest(row=row):
                self.assertIsNone(self.reader.current())

    def test_reader_failure(self) -> None:
        self.connect.side_effect = OSError("unavailable")
        self.assertIsNone(self.reader.current())
        self.connect.assert_called_once()

    def test_append_commits_matching_receipt(self) -> None:
        self.cursor.fetchone.return_value = (self.proposed.digest, "2")
        self.assertTrue(self.publisher.append(self.previous, self.proposed))
        args = self.cursor.execute.call_args.args
        self.assertEqual(args[0], (
            "SELECT digest, generation FROM codeaudit_trust.rotate("
            "%s::text, %s::bigint, %s::bigint, %s::bigint, %s::bigint, %s::text)"
        ))
        self.assertEqual(args[1], (self.proposed.digest, "2", "100", "300",
                                  "1", self.previous.digest))
        self.connection.commit.assert_called_once()
        self.connection.close.assert_called_once()

    def test_stale_predecessor_denied(self) -> None:
        self.cursor.fetchone.return_value = None
        self.assertFalse(self.publisher.append(self.previous, self.proposed))
        self.connection.commit.assert_not_called()
        self.connection.rollback.assert_called_once()

    def test_generation_skip_or_digest_reuse_denied(self) -> None:
        for anchor in (replace(self.proposed, generation=3),
                       replace(self.proposed, generation=1),
                       replace(self.proposed, digest=self.previous.digest)):
            with self.subTest(anchor=anchor):
                self.assertFalse(self.publisher.append(self.previous, anchor))
        self.connect.assert_not_called()

    def test_ambiguous_commit_denied_without_retry(self) -> None:
        self.cursor.fetchone.return_value = (self.proposed.digest, "2")
        self.connection.commit.side_effect = OSError("lost acknowledgement")
        self.assertFalse(self.publisher.append(self.previous, self.proposed))
        self.connect.assert_called_once()
        self.connection.commit.assert_called_once()
        self.connection.close.assert_called_once()

    def test_autocommit_denied(self) -> None:
        self.connection.autocommit = True
        self.assertIsNone(self.reader.current())
        self.assertFalse(self.publisher.append(self.previous, self.proposed))
        self.connection.cursor.assert_not_called()

    def test_mismatched_receipt_denied(self) -> None:
        self.cursor.fetchone.return_value = (self.proposed.digest, "3")
        self.assertFalse(self.publisher.append(self.previous, self.proposed))
        self.connection.commit.assert_not_called()
        self.connection.rollback.assert_called_once()
