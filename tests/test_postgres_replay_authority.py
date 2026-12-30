"""Driver-contract unit tests; no real PostgreSQL server is used here."""
import unittest
from unittest.mock import Mock, call

from codeaudit.infrastructure.postgres_replay_authority import PostgresReplayAuthority

DIGEST = "sha256:" + "a" * 64


class PostgresReplayAuthorityTest(unittest.TestCase):
    def setUp(self):
        self.connection = Mock()
        self.connection.autocommit = False
        self.cursor = self.connection.cursor.return_value
        self.cursor.fetchone.return_value = (DIGEST,)
        self.connect = Mock(return_value=self.connection)
        self.authority = PostgresReplayAuthority(self.connect)

    def test_reservation_commits_after_parameterized_insert(self):
        self.assertTrue(self.authority.reserve_once(DIGEST))
        self.assertEqual(self.cursor.execute.call_args_list, [
            call("SET LOCAL synchronous_commit = 'on'"),
            call("SET LOCAL statement_timeout = '3000ms'"),
            call("SET LOCAL lock_timeout = '1000ms'"),
            call("INSERT INTO codeaudit_replay.manifest_claims (digest) VALUES (%s) "
                 "ON CONFLICT (digest) DO NOTHING RETURNING digest", (DIGEST,)),
        ])
        self.assertEqual(self.connection.mock_calls[-3:], [
            call.cursor().close(), call.commit(), call.close(),
        ])
        self.connection.rollback.assert_not_called()

    def test_duplicate_never_commits(self):
        self.cursor.fetchone.return_value = None
        self.assertFalse(self.authority.reserve_once(DIGEST))
        self.connection.commit.assert_not_called()
        self.connection.rollback.assert_called_once_with()
        self.connection.close.assert_called_once_with()

    def test_unexpected_response_denied(self):
        for row in [(DIGEST, DIGEST), ("wrong",), [DIGEST], True]:
            with self.subTest(row=row):
                self.cursor.fetchone.return_value = row
                self.assertFalse(self.authority.reserve_once(DIGEST))
        self.connection.commit.assert_not_called()

    def test_invalid_digest_never_connects(self):
        for digest in ("", "sha256:" + "A" * 64, DIGEST + "\n"):
            self.assertFalse(self.authority.reserve_once(digest))
        self.connect.assert_not_called()

    def test_autocommit_connection_denied(self):
        self.connection.autocommit = True
        self.assertFalse(self.authority.reserve_once(DIGEST))
        self.connection.cursor.assert_not_called()
        self.connection.close.assert_called_once_with()

    def test_connection_failure_denied_without_retry(self):
        self.connect.side_effect = OSError("unavailable")
        self.assertFalse(self.authority.reserve_once(DIGEST))
        self.connect.assert_called_once_with()

    def test_statement_failure_rolls_back(self):
        self.cursor.execute.side_effect = OSError("statement failed")
        self.assertFalse(self.authority.reserve_once(DIGEST))
        self.connection.rollback.assert_called_once_with()
        self.connection.commit.assert_not_called()
        self.cursor.close.assert_called_once_with()
        self.connection.close.assert_called_once_with()

    def test_ambiguous_commit_denied_without_retry(self):
        self.connection.commit.side_effect = OSError("lost response")
        self.assertFalse(self.authority.reserve_once(DIGEST))
        self.connection.commit.assert_called_once_with()
        self.connection.close.assert_called_once_with()
        self.connect.assert_called_once_with()

    def test_rollback_failure_still_denies_and_closes(self):
        self.cursor.execute.side_effect = OSError("statement failed")
        self.connection.rollback.side_effect = OSError("rollback failed")
        self.assertFalse(self.authority.reserve_once(DIGEST))
        self.connection.close.assert_called_once_with()

    def test_close_failure_after_commit_denies(self):
        self.connection.close.side_effect = OSError("connection lost")
        self.assertFalse(self.authority.reserve_once(DIGEST))
        self.connection.commit.assert_called_once_with()
        self.connect.assert_called_once_with()
