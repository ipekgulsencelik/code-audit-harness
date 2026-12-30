"""Ambiguous synchronous commit in the disposable replica fixture."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue
from time import monotonic, sleep
import os
import unittest

import psycopg

from codeaudit.infrastructure.postgres_connection import (
    PostgresConnectionConfig, connect_postgres,
)
from codeaudit.infrastructure.postgres_replay_authority import (
    PostgresReplayAuthority, ReservationConnection,
)


class CommitFaultLiveTest(unittest.TestCase):
    def setUp(self) -> None:
        if os.environ.get("CODEAUDIT_POSTGRES_FIXTURE") != "1":
            self.fail("Disposable PostgreSQL fixture required.")
        self.socket_directory = os.environ["CODEAUDIT_COMMIT_FIXTURE_SOCKET"]
        self.digest = os.environ["CODEAUDIT_COMMIT_FAULT_DIGEST"]
        self.credential = os.environ["CODEAUDIT_POSTGRES_TEST_PASSWORD"]
        self.primary = PostgresConnectionConfig(
            "localhost", 55432, "codeaudit_replay_test", "codeaudit_replay_worker",
            Path(os.environ["CODEAUDIT_POSTGRES_TEST_CA"]),
        )

    def admin(self, port: int) -> psycopg.Connection:
        # Only the private CI fixture exposes this local administrative socket.
        return psycopg.connect(
            host=self.socket_directory, port=port, dbname="codeaudit_replay_test",
            user="fixture_admin", autocommit=True, connect_timeout=5,
            options="-c statement_timeout=3000",
        )

    def assert_claim_present(self, port: int) -> None:
        with self.admin(port) as admin:
            row = admin.execute(
                "SELECT digest FROM codeaudit_replay.manifest_claims WHERE digest = %s",
                (self.digest,),
            ).fetchone()
            self.assertEqual(row, (self.digest,))

    def test_unacknowledged_commit_during_replica_disconnect(self) -> None:
        backend: Queue[int] = Queue(maxsize=1)

        def connect() -> ReservationConnection:
            connection = connect_postgres(self.primary, password=self.credential)
            try:
                cursor = connection.cursor()
                try:
                    cursor.execute("SELECT pg_backend_pid()")
                    row = cursor.fetchone()
                    if row is None:
                        raise RuntimeError("Missing worker backend PID.")
                    pid = int(row[0])
                finally:
                    cursor.close()
                connection.rollback()
                backend.put_nowait(pid)
                return connection
            except Exception:
                connection.close()
                raise

        authority = PostgresReplayAuthority(connect)
        with self.admin(55432) as admin:
            self.assertEqual(admin.execute(
                "SELECT count(*) FROM pg_stat_replication"
            ).fetchone(), (0,))
            self.assertIsNone(admin.execute(
                "SELECT digest FROM codeaudit_replay.manifest_claims WHERE digest = %s",
                (self.digest,),
            ).fetchone())
            with ThreadPoolExecutor(max_workers=1) as pool:
                job = pool.submit(authority.reserve_once, self.digest)
                pid = backend.get(timeout=7)
                observed = False
                try:
                    deadline = monotonic() + 2
                    while monotonic() < deadline and not job.done():
                        row = admin.execute(
                            "SELECT wait_event_type, wait_event FROM pg_stat_activity "
                            "WHERE pid = %s AND usename = 'codeaudit_replay_worker'",
                            (pid,),
                        ).fetchone()
                        if row == ("IPC", "SyncRep"):
                            observed = True
                            break
                        sleep(0.02)
                    self.assertTrue(observed, "Expected actual synchronous commit wait.")
                    self.assertFalse(job.done(), "Commit returned before replica acknowledgement.")
                finally:
                    # Terminate the observed worker session, not the database.
                    terminated = admin.execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                        "WHERE pid = %s AND usename = 'codeaudit_replay_worker'",
                        (pid,),
                    ).fetchone()
                self.assertEqual(terminated, (True,))
                self.assertFalse(job.result(timeout=7), "Ambiguous commit must deny.")
        # PostgreSQL can have committed locally before waiting for SyncRep.
        # A denied result is not proof that the claim was rolled back.
        self.assert_claim_present(55432)

    def test_recovered_replica_contains_ambiguous_claim(self) -> None:
        self.assert_claim_present(55432)
        self.assert_claim_present(55433)
        authority = PostgresReplayAuthority(
            lambda: connect_postgres(self.primary, password=self.credential),
        )
        self.assertFalse(authority.reserve_once(self.digest))

    def test_promoted_replica_keeps_ambiguous_claim_consumed(self) -> None:
        self.assert_claim_present(55433)
        promoted = PostgresConnectionConfig(
            self.primary.host, 55433, self.primary.database, self.primary.user,
            self.primary.ca_certificate,
        )
        authority = PostgresReplayAuthority(
            lambda: connect_postgres(promoted, password=self.credential),
        )
        self.assertFalse(authority.reserve_once(self.digest))


if __name__ == "__main__":
    unittest.main()
