"""Driver contract tests; real database locking is independently tested."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

from codeaudit.domain.trust_anchor import TrustAnchor
from codeaudit.domain.trusted_time import TrustedTimeWindow
from codeaudit.infrastructure.postgres_bound_reservation import PostgresBoundReservation


class PostgresBoundReservationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.digest = "sha256:" + "a" * 64
        self.anchor = TrustAnchor("sha256:" + "b" * 64, 7, 100, 200)
        self.window = TrustedTimeWindow(150, 151)
        self.connection = Mock()
        self.connection.autocommit = False
        self.cursor = self.connection.cursor.return_value
        self.cursor.fetchone.return_value = (self.digest, self.anchor.digest, "7")
        self.connect = Mock(return_value=self.connection)
        self.reservation = PostgresBoundReservation(self.connect)

    def reserve(self) -> bool:
        return self.reservation.reserve(self.digest, anchor=self.anchor, window=self.window)

    def test_exact_bound_receipt_commits(self) -> None:
        self.assertTrue(self.reserve())
        self.assertEqual(self.cursor.execute.call_args_list[0].args,
                         ("SET TRANSACTION ISOLATION LEVEL READ COMMITTED",))
        query, params = self.cursor.execute.call_args.args
        self.assertIn("codeaudit_trust.reserve_bound", query)
        self.assertEqual(params, (self.digest, self.anchor.digest, "7", "100", "200", "150", "151"))
        self.connection.commit.assert_called_once()
        self.connection.close.assert_called_once()

    def test_invalid_digest_denied_before_connect(self) -> None:
        self.digest = "bad"
        self.assertFalse(self.reserve())
        self.connect.assert_not_called()

    def test_expired_anchor_denied_before_connect(self) -> None:
        self.anchor = replace(self.anchor, expires_at=151)
        self.assertFalse(self.reserve())
        self.connect.assert_not_called()

    def test_duplicate_or_stale_denied(self) -> None:
        self.cursor.fetchone.return_value = None
        self.assertFalse(self.reserve())
        self.connection.commit.assert_not_called()
        self.connection.rollback.assert_called_once()

    def test_wrong_generation_receipt_denied(self) -> None:
        self.cursor.fetchone.return_value = (self.digest, self.anchor.digest, "8")
        self.assertFalse(self.reserve())
        self.connection.commit.assert_not_called()

    def test_wrong_anchor_receipt_denied(self) -> None:
        self.cursor.fetchone.return_value = (self.digest, self.digest, "7")
        self.assertFalse(self.reserve())
        self.connection.commit.assert_not_called()

    def test_ambiguous_commit_not_retried(self) -> None:
        self.connection.commit.side_effect = OSError("lost acknowledgement")
        self.assertFalse(self.reserve())
        self.connect.assert_called_once()
        self.connection.commit.assert_called_once()
        self.connection.close.assert_called_once()

    def test_connection_failure_denied(self) -> None:
        self.connect.side_effect = OSError("unavailable")
        self.assertFalse(self.reserve())
        self.connect.assert_called_once()

    def test_autocommit_denied(self) -> None:
        self.connection.autocommit = True
        self.assertFalse(self.reserve())
        self.connection.cursor.assert_not_called()

    def test_close_failure_denies_success(self) -> None:
        self.connection.close.side_effect = OSError("unavailable")
        self.assertFalse(self.reserve())
        self.connection.commit.assert_called_once()
