"""Collect real PostgreSQL history from the disposable promoted fixture."""
import os
from pathlib import Path
import unittest

from codeaudit.domain.wal_continuity import parse_lsn
from codeaudit.domain.wal_history import matches_pinned_direct_fork
from codeaudit.infrastructure.wal_history_reader import read_timeline_history


class WalHistoryLiveTest(unittest.TestCase):
    def test_promoted_history_collected(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable PostgreSQL fixture required.")
        directory = Path(os.environ["CODEAUDIT_HISTORY_DIRECTORY"])
        child = int(os.environ["CODEAUDIT_HISTORY_CHILD"])
        parent = int(os.environ["CODEAUDIT_WAL_PARENT_TIMELINE"])
        fork = parse_lsn(os.environ["CODEAUDIT_HISTORY_FORK"])
        floor = parse_lsn(os.environ["CODEAUDIT_WAL_TEST_LSN"])
        pin = os.environ["CODEAUDIT_HISTORY_PIN"]
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            data = read_timeline_history(fd, child=child, owner_uid=os.getuid())
        finally:
            os.close(fd)
        if data is None:
            self.fail("Expected promoted fixture history.")
        self.assertGreaterEqual(fork, floor)
        self.assertTrue(matches_pinned_direct_fork(
            data, pin=pin, parent=parent, child=child, fork_lsn=fork,
        ))
        self.assertFalse(matches_pinned_direct_fork(
            data + b"# changed\n", pin=pin, parent=parent, child=child, fork_lsn=fork,
        ))


if __name__ == "__main__":
    unittest.main()
