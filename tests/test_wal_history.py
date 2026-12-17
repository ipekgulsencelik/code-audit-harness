"""Synthetic timeline history parsing and independent pin checks."""
import unittest

from codeaudit.domain.wal_continuity import parse_lsn
from codeaudit.domain.wal_history import history_digest, matches_pinned_direct_fork


class WalHistoryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.history = b"1\t0/100\tfirst fork\n4\t1/200\tsecond fork\n"
        self.pin = history_digest(7, self.history)

    def matches(self, history: bytes, pin: str) -> bool:
        return matches_pinned_direct_fork(
            history, pin=pin, parent=4, child=7, fork_lsn=parse_lsn("1/200"),
        )

    def test_direct_parent_and_exact_pin(self) -> None:
        self.assertTrue(self.matches(self.history, self.pin))

    def test_mutation_denied(self) -> None:
        self.assertFalse(self.matches(self.history + b"# edited\n", self.pin))

    def test_wrong_pin_denied(self) -> None:
        self.assertFalse(self.matches(self.history, "sha256:" + "0" * 64))

    def test_child_identity_bound(self) -> None:
        self.assertNotEqual(self.pin, history_digest(8, self.history))

    def test_ancestor_is_not_direct_parent(self) -> None:
        self.assertFalse(matches_pinned_direct_fork(
            self.history, pin=self.pin, parent=1, child=7, fork_lsn=parse_lsn("0/100"),
        ))

    def test_wrong_fork_denied(self) -> None:
        self.assertFalse(matches_pinned_direct_fork(
            self.history, pin=self.pin, parent=4, child=7, fork_lsn=parse_lsn("1/201"),
        ))

    def test_invalid_history_even_with_matching_pin(self) -> None:
        for raw in (
            b"# only a comment\n", b"4\t1/200\n4\t1/200\n",
            b"5\t1/100\n4\t1/200\n", b"1\t2/0\n4\t1/200\n",
            b"7\t1/200\n", b"04\t1/200\n", b"1\t0/0\n4\t1/200\n",
            b"4\t1/200\t\xff\n", b"4\t1/200\x00\n", b"4\tbad\n",
        ):
            with self.subTest(raw=raw):
                self.assertFalse(self.matches(raw, history_digest(7, raw)))

    def test_oversized_input_denied(self) -> None:
        self.assertFalse(self.matches(b"x" * 65537, self.pin))
        with self.assertRaises(ValueError):
            history_digest(7, b"x" * 65537)

    def test_blank_and_comment_lines(self) -> None:
        raw = b"# history\n\n1\t0/100\n4\t1/200\t reason\n"
        self.assertTrue(self.matches(raw, history_digest(7, raw)))

    def test_equal_ancestor_positions_allowed(self) -> None:
        raw = b"1\t1/200\n4\t1/200\n"
        self.assertTrue(self.matches(raw, history_digest(7, raw)))
