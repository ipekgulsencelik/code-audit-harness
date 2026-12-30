#!/usr/bin/env bash
# Run only in an isolated, disposable CI runner as an unprivileged user.
set -euo pipefail
umask 077
if [[ "${GITHUB_ACTIONS:-}" != true || "$(id -u)" == 0 ]]; then
    echo "Disposable unprivileged CI runner required." >&2
    exit 2
fi
# Do not inherit libpq service/host overrides from the runner.
for variable in "${!PG@}"; do unset "$variable"; done
bindir="$(pg_config --bindir)"
for binary in initdb pg_ctl psql pg_basebackup; do
    test -x "$bindir/$binary"
done
fixture="$(mktemp -d "${RUNNER_TEMP:?}/codeaudit-pg.XXXXXXXX")"
cleanup() {
    local result=$?
    trap - EXIT
    if "$bindir/pg_ctl" -D "$fixture/witness" status >/dev/null 2>&1; then
        if ! "$bindir/pg_ctl" -D "$fixture/witness" -m fast -w -t 20 stop >/dev/null; then
            echo "Witness cleanup failed; discard runner." >&2
            exit 2
        fi
    fi
    if "$bindir/pg_ctl" -D "$fixture/standby" status >/dev/null 2>&1; then
        if ! "$bindir/pg_ctl" -D "$fixture/standby" -m fast -w -t 20 stop >/dev/null; then
            echo "Standby cleanup failed; discard runner." >&2
            exit 2
        fi
    fi
    if "$bindir/pg_ctl" -D "$fixture/data" status >/dev/null 2>&1; then
        if ! "$bindir/pg_ctl" -D "$fixture/data" -m fast -w -t 20 stop >/dev/null; then
            echo "PostgreSQL fixture cleanup failed; discard runner." >&2
            exit 2
        fi
    fi
    rm -rf -- "$fixture"
    exit "$result"
}
trap cleanup EXIT
mkdir "$fixture/socket"
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -sha256 \
    -subj /CN=Codeaudit-Fixture-CA -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$fixture/ca.key" -out "$fixture/ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost \
    -keyout "$fixture/server.key" -out "$fixture/server.csr" 2>/dev/null
printf '%s\n' 'subjectAltName=DNS:localhost' 'extendedKeyUsage=serverAuth' \
    'basicConstraints=critical,CA:FALSE' > "$fixture/server.ext"
openssl x509 -req -in "$fixture/server.csr" -CA "$fixture/ca.pem" \
    -CAkey "$fixture/ca.key" -CAcreateserial -days 1 -sha256 \
    -extfile "$fixture/server.ext" -out "$fixture/server.pem" 2>/dev/null
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -sha256 \
    -subj /CN=Codeaudit-Unrelated-CA -addext 'basicConstraints=critical,CA:TRUE' \
    -keyout "$fixture/other.key" -out "$fixture/other.pem" 2>/dev/null
chmod 600 "$fixture/server.key"
"$bindir/initdb" -D "$fixture/data" --username=fixture_admin \
    --auth-local=trust --auth-host=scram-sha-256 > "$fixture/initdb.log"
cat > "$fixture/data/pg_hba.conf" <<'HBA'
local all fixture_admin trust
local replication fixture_admin trust
hostssl codeaudit_replay_test codeaudit_replay_worker 127.0.0.1/32 scram-sha-256
hostssl codeaudit_replay_test codeaudit_wal_monitor 127.0.0.1/32 scram-sha-256
hostssl codeaudit_trust_test codeaudit_trust_reader 127.0.0.1/32 scram-sha-256
hostssl codeaudit_trust_test codeaudit_trust_publisher 127.0.0.1/32 scram-sha-256
hostssl codeaudit_bound_test codeaudit_trust_reader 127.0.0.1/32 scram-sha-256
hostssl codeaudit_bound_test codeaudit_trust_publisher 127.0.0.1/32 scram-sha-256
hostssl codeaudit_bound_test codeaudit_admission_worker 127.0.0.1/32 scram-sha-256
host all all 127.0.0.1/32 reject
HBA
"$bindir/pg_ctl" -D "$fixture/data" -l "$fixture/server.log" -w -t 30 \
    -o "-h 127.0.0.1 -p 55432 -k $fixture/socket -c ssl=on -c ssl_cert_file=$fixture/server.pem -c ssl_key_file=$fixture/server.key -c password_encryption=scram-sha-256 -c fsync=on -c synchronous_commit=on" start
export CODEAUDIT_POSTGRES_TEST_PASSWORD="$(openssl rand -hex 32)"
admin=("$bindir/psql" -X -w -v ON_ERROR_STOP=1 -h "$fixture/socket" -p 55432 -U fixture_admin)
"${admin[@]}" -d postgres <<'SQL'
\getenv worker_password CODEAUDIT_POSTGRES_TEST_PASSWORD
CREATE ROLE codeaudit_replay_owner NOLOGIN;
CREATE ROLE codeaudit_replay_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'worker_password';
CREATE DATABASE codeaudit_replay_test OWNER codeaudit_replay_owner;
REVOKE ALL ON DATABASE codeaudit_replay_test FROM PUBLIC;
GRANT CONNECT ON DATABASE codeaudit_replay_test TO codeaudit_replay_worker;
SQL
"${admin[@]}" -d codeaudit_replay_test \
    -c 'SET ROLE codeaudit_replay_owner' \
    -f deploy/replay-authority/001_reservations.sql
export CODEAUDIT_POSTGRES_FIXTURE=1
export CODEAUDIT_POSTGRES_TEST_CA="$fixture/ca.pem"
export CODEAUDIT_POSTGRES_TEST_OTHER_CA="$fixture/other.pem"
export PSYCOPG_IMPL=binary
# Exercise real TLS and Ed25519 time exchange using disposable loopback sockets.
export CODEAUDIT_TIME_TEST_CERT="$fixture/server.pem"
export CODEAUDIT_TIME_TEST_KEY="$fixture/server.key"
python tests/integration/test_tls_time_live.py -v
python tests/integration/test_tls_recovery_live.py -v
python tests/integration/test_tls_writer_view_live.py -v
python tests/integration/test_tls_fence_evidence_live.py -v
unset CODEAUDIT_TIME_TEST_CERT CODEAUDIT_TIME_TEST_KEY
python -m unittest discover -s tests/integration -p test_postgres_live.py -v

# Separate database and role credentials, inside the same disposable cluster.
export CODEAUDIT_TRUST_READER_PASSWORD="$(openssl rand -hex 32)"
export CODEAUDIT_TRUST_PUBLISHER_PASSWORD="$(openssl rand -hex 32)"
"${admin[@]}" -d postgres <<'SQL'
\getenv reader_password CODEAUDIT_TRUST_READER_PASSWORD
\getenv publisher_password CODEAUDIT_TRUST_PUBLISHER_PASSWORD
CREATE ROLE codeaudit_trust_owner NOLOGIN;
CREATE ROLE codeaudit_trust_reader LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'reader_password';
CREATE ROLE codeaudit_trust_publisher LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'publisher_password';
CREATE DATABASE codeaudit_trust_test OWNER codeaudit_trust_owner;
REVOKE ALL ON DATABASE codeaudit_trust_test FROM PUBLIC;
GRANT CONNECT ON DATABASE codeaudit_trust_test TO codeaudit_trust_reader, codeaudit_trust_publisher;
SQL
"${admin[@]}" -d codeaudit_trust_test \
    -c 'SET ROLE codeaudit_trust_owner' \
    -f deploy/trust-authority/001_generations.sql \
    -f deploy/trust-authority/002_controlled_rotation.sql \
    -c "INSERT INTO codeaudit_trust.generations (generation, digest, not_before, expires_at) VALUES (1, 'sha256:' || repeat('a', 64), 100, 300)"
# Independently initialized witness cluster, not a replica of the authority.
# The fixture shares a runner and test CA; this is not production isolation.
"$bindir/initdb" -D "$fixture/witness" --username=fixture_witness_admin \
    --auth-local=trust --auth-host=scram-sha-256 > "$fixture/witness-initdb.log"
cat > "$fixture/witness/pg_hba.conf" <<'HBA'
local all fixture_witness_admin trust
hostssl codeaudit_fence_test codeaudit_fence_reader 127.0.0.1/32 scram-sha-256
hostssl codeaudit_fence_test codeaudit_fence_publisher 127.0.0.1/32 scram-sha-256
hostssl codeaudit_writer_test codeaudit_writer_reader 127.0.0.1/32 scram-sha-256
hostssl codeaudit_writer_test codeaudit_writer_publisher 127.0.0.1/32 scram-sha-256
hostssl codeaudit_trust_test codeaudit_trust_reader 127.0.0.1/32 scram-sha-256
hostssl codeaudit_trust_test codeaudit_trust_publisher 127.0.0.1/32 scram-sha-256
hostssl codeaudit_bound_test codeaudit_trust_reader 127.0.0.1/32 scram-sha-256
hostssl codeaudit_bound_test codeaudit_trust_publisher 127.0.0.1/32 scram-sha-256
host all all 127.0.0.1/32 reject
HBA
witness_options="-h 127.0.0.1 -p 55434 -k $fixture/socket -c ssl=on -c ssl_cert_file=$fixture/server.pem -c ssl_key_file=$fixture/server.key -c password_encryption=scram-sha-256 -c fsync=on -c synchronous_commit=on"
"$bindir/pg_ctl" -D "$fixture/witness" -l "$fixture/witness.log" -w -t 30 \
    -o "$witness_options" start
export CODEAUDIT_WITNESS_READER_PASSWORD="$(openssl rand -hex 32)"
export CODEAUDIT_WITNESS_PUBLISHER_PASSWORD="$(openssl rand -hex 32)"
witness_admin=("$bindir/psql" -X -w -v ON_ERROR_STOP=1 -h "$fixture/socket" -p 55434 -U fixture_witness_admin)
"${witness_admin[@]}" -d postgres <<'SQL'
\getenv reader_password CODEAUDIT_WITNESS_READER_PASSWORD
\getenv publisher_password CODEAUDIT_WITNESS_PUBLISHER_PASSWORD
CREATE ROLE codeaudit_trust_owner NOLOGIN;
CREATE ROLE codeaudit_trust_reader LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'reader_password';
CREATE ROLE codeaudit_trust_publisher LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'publisher_password';
CREATE DATABASE codeaudit_trust_test OWNER codeaudit_trust_owner;
REVOKE ALL ON DATABASE codeaudit_trust_test FROM PUBLIC;
GRANT CONNECT ON DATABASE codeaudit_trust_test TO codeaudit_trust_reader, codeaudit_trust_publisher;
SQL
"${witness_admin[@]}" -d codeaudit_trust_test \
    -c 'SET ROLE codeaudit_trust_owner' \
    -f deploy/trust-authority/001_generations.sql \
    -f deploy/trust-authority/002_controlled_rotation.sql \
    -c "INSERT INTO codeaudit_trust.generations (generation, digest, not_before, expires_at) VALUES (1, 'sha256:' || repeat('a', 64), 100, 300)"
python tests/integration/test_postgres_witness_live.py PostgresWitnessLiveTests.test_publication_and_pre_admission -v
python tests/integration/test_postgres_witness_live.py PostgresWitnessLiveTests.test_partial_rotation_denied -v
"$bindir/pg_ctl" -D "$fixture/witness" -m immediate -w -t 30 stop
"$bindir/pg_ctl" -D "$fixture/witness" -l "$fixture/witness.log" -w -t 30 \
    -o "$witness_options" start
python tests/integration/test_postgres_witness_live.py PostgresWitnessLiveTests.test_witness_survives_restart -v
python tests/integration/test_postgres_trust_live.py -v
# Experimental unified trust/replay database; never a production fallback.
export CODEAUDIT_ADMISSION_PASSWORD="$(openssl rand -hex 32)"
"${admin[@]}" -d postgres <<'SQL'
\getenv admission_password CODEAUDIT_ADMISSION_PASSWORD
CREATE ROLE codeaudit_bound_owner NOLOGIN;
CREATE ROLE codeaudit_admission_worker LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'admission_password';
CREATE DATABASE codeaudit_bound_test OWNER codeaudit_bound_owner;
REVOKE ALL ON DATABASE codeaudit_bound_test FROM PUBLIC;
GRANT CONNECT ON DATABASE codeaudit_bound_test TO codeaudit_trust_reader, codeaudit_trust_publisher, codeaudit_admission_worker;
SQL
"${admin[@]}" -d codeaudit_bound_test \
    -c 'SET ROLE codeaudit_bound_owner' \
    -f deploy/replay-authority/001_reservations.sql \
    -f deploy/trust-authority/001_generations.sql \
    -f deploy/trust-authority/002_controlled_rotation.sql \
    -c "INSERT INTO codeaudit_replay.manifest_claims (digest) VALUES ('sha256:' || repeat('d', 64))" \
    -c "INSERT INTO codeaudit_trust.generations (generation, digest, not_before, expires_at) VALUES (1, 'sha256:' || repeat('a', 64), 100, 300)" \
    -f deploy/trust-authority/003_atomic_reservation.sql
# A separate witness database on the independently initialized witness cluster.
# Run composed tests before the standalone reservation tests rotate the primary.
"${witness_admin[@]}" -d postgres <<'SQL'
CREATE DATABASE codeaudit_bound_test OWNER codeaudit_trust_owner;
REVOKE ALL ON DATABASE codeaudit_bound_test FROM PUBLIC;
GRANT CONNECT ON DATABASE codeaudit_bound_test TO codeaudit_trust_reader, codeaudit_trust_publisher;
SQL
"${witness_admin[@]}" -d codeaudit_bound_test \
    -c 'SET ROLE codeaudit_trust_owner' \
    -f deploy/trust-authority/001_generations.sql \
    -f deploy/trust-authority/002_controlled_rotation.sql \
    -c "INSERT INTO codeaudit_trust.generations (generation, digest, not_before, expires_at) VALUES (1, 'sha256:' || repeat('a', 64), 100, 300)"
python tests/integration/test_postgres_bound_pre_admission_live.py -v
python tests/integration/test_postgres_bound_live.py -v

# Writer metadata has a dedicated database and roles on the witness cluster.
# These synthetic node identities do not describe or fence physical primaries.
export CODEAUDIT_WRITER_READER_PASSWORD="$(openssl rand -hex 32)"
export CODEAUDIT_WRITER_PUBLISHER_PASSWORD="$(openssl rand -hex 32)"
"${witness_admin[@]}" -d postgres <<'SQL'
\getenv reader_password CODEAUDIT_WRITER_READER_PASSWORD
\getenv publisher_password CODEAUDIT_WRITER_PUBLISHER_PASSWORD
CREATE ROLE codeaudit_writer_owner NOLOGIN;
CREATE ROLE codeaudit_writer_reader LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'reader_password';
CREATE ROLE codeaudit_writer_publisher LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'publisher_password';
CREATE DATABASE codeaudit_writer_test OWNER codeaudit_writer_owner;
REVOKE ALL ON DATABASE codeaudit_writer_test FROM PUBLIC;
GRANT CONNECT ON DATABASE codeaudit_writer_test TO codeaudit_writer_reader, codeaudit_writer_publisher;
SQL
"${witness_admin[@]}" -d codeaudit_writer_test \
    -c 'SET ROLE codeaudit_writer_owner' \
    -f deploy/writer-authority/001_epochs.sql \
    -c "INSERT INTO codeaudit_writer.epochs VALUES ('sha256:' || repeat('a', 64), 1, 1, 'node-a', 'node-b', 'sha256:' || repeat('b', 64))"
python tests/integration/test_postgres_writer_epoch_live.py WriterEpochLiveTest.test_privileges -v
python tests/integration/test_postgres_writer_epoch_live.py WriterEpochLiveTest.test_predecessor_and_concurrent_successors -v

# Fence metadata is a separate protected database; controls are synthetic.
export CODEAUDIT_FENCE_READER_PASSWORD="$(openssl rand -hex 32)"
export CODEAUDIT_FENCE_PUBLISHER_PASSWORD="$(openssl rand -hex 32)"
"${witness_admin[@]}" -d postgres <<'SQL'
\getenv reader_password CODEAUDIT_FENCE_READER_PASSWORD
\getenv publisher_password CODEAUDIT_FENCE_PUBLISHER_PASSWORD
CREATE ROLE codeaudit_fence_owner NOLOGIN;
CREATE ROLE codeaudit_fence_reader LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'reader_password';
CREATE ROLE codeaudit_fence_publisher LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'publisher_password';
CREATE DATABASE codeaudit_fence_test OWNER codeaudit_fence_owner;
REVOKE ALL ON DATABASE codeaudit_fence_test FROM PUBLIC;
GRANT CONNECT ON DATABASE codeaudit_fence_test TO codeaudit_fence_reader, codeaudit_fence_publisher;
SQL
plan_pin="$(PYTHONPATH=tests/integration python -c 'from test_postgres_fence_hold_live import fixture_plan, fence_plan_pin; print(fence_plan_pin(fixture_plan()))')"
composed_pin="$(PYTHONPATH=tests/integration python -c 'from test_postgres_fence_hold_live import composed_plan, fence_plan_pin; print(fence_plan_pin(composed_plan()))')"
"${witness_admin[@]}" -d codeaudit_fence_test \
    -c 'SET ROLE codeaudit_fence_owner' \
    -f deploy/fence-authority/001_hold_snapshots.sql \
    -f deploy/fence-authority/002_publish_snapshots.sql \
    -v plan_pin="$plan_pin" -v composed_pin="$composed_pin" -f - <<'SQL'
INSERT INTO codeaudit_fence.hold_snapshots VALUES (
    'sha256:' || repeat('a', 64), 'sha256:' || repeat('e', 64),
    'sha256:' || repeat('d', 64), :'plan_pin', 1, true, true, true, true
);
INSERT INTO codeaudit_fence.hold_snapshots VALUES (
    'sha256:' || repeat('a', 64), 'sha256:' || repeat('2', 64),
    'sha256:' || repeat('1', 64), :'composed_pin', 1, true, true, true, true
);
SQL
python tests/integration/test_postgres_fence_hold_live.py FenceHoldLiveTest.test_privileges -v
python tests/integration/test_postgres_fence_hold_live.py FenceHoldLiveTest.test_exact_predecessor_and_concurrent_successors -v
python tests/integration/test_postgres_fence_hold_live.py FenceHoldLiveTest.test_terminal_hold -v
python tests/integration/test_postgres_fence_hold_live.py FenceHoldLiveTest.test_composed_hold_evidence_detects_intervening_revision -v
"$bindir/pg_ctl" -D "$fixture/witness" -m immediate -w -t 30 stop
python tests/integration/test_postgres_writer_epoch_live.py WriterEpochLiveTest.test_during_outage -v
python tests/integration/test_postgres_fence_hold_live.py FenceHoldLiveTest.test_during_outage -v
"$bindir/pg_ctl" -D "$fixture/witness" -l "$fixture/witness.log" -w -t 30 \
    -o "$witness_options" start
python tests/integration/test_postgres_writer_epoch_live.py WriterEpochLiveTest.test_after_recovery -v
python tests/integration/test_postgres_fence_hold_live.py FenceHoldLiveTest.test_after_recovery -v
python tests/integration/test_postgres_fence_hold_live.py FenceHoldLiveTest.test_composed_hold_history_after_recovery -v
unset CODEAUDIT_FENCE_READER_PASSWORD CODEAUDIT_FENCE_PUBLISHER_PASSWORD
unset CODEAUDIT_WRITER_READER_PASSWORD CODEAUDIT_WRITER_PUBLISHER_PASSWORD
"$bindir/pg_ctl" -D "$fixture/witness" -m fast -w -t 20 stop
unset CODEAUDIT_WITNESS_READER_PASSWORD CODEAUDIT_WITNESS_PUBLISHER_PASSWORD
unset CODEAUDIT_ADMISSION_PASSWORD
unset CODEAUDIT_TRUST_READER_PASSWORD CODEAUDIT_TRUST_PUBLISHER_PASSWORD

# Exercise actual crash recovery, not a clean restart or a mocked outage.
# The only cluster stopped here is the freshly created private fixture.
export CODEAUDIT_POSTGRES_RECOVERY_DIGEST="sha256:$(openssl rand -hex 32)"
python tests/integration/test_postgres_recovery.py PostgresRecoveryTests.test_before_crash -v
"$bindir/pg_ctl" -D "$fixture/data" -m immediate -w -t 30 stop
python tests/integration/test_postgres_recovery.py PostgresRecoveryTests.test_during_outage -v
"$bindir/pg_ctl" -D "$fixture/data" -l "$fixture/server.log" -w -t 30 \
    -o "-h 127.0.0.1 -p 55432 -k $fixture/socket -c ssl=on -c ssl_cert_file=$fixture/server.pem -c ssl_key_file=$fixture/server.key -c password_encryption=scram-sha-256 -c fsync=on -c synchronous_commit=on" start
python tests/integration/test_postgres_recovery.py PostgresRecoveryTests.test_after_recovery -v

# Provision a distinct observation-only login before the physical backup.
export CODEAUDIT_WAL_MONITOR_PASSWORD="$(openssl rand -hex 32)"
"${admin[@]}" -d postgres <<'SQL'
\getenv monitor_password CODEAUDIT_WAL_MONITOR_PASSWORD
CREATE ROLE codeaudit_wal_monitor LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'monitor_password';
GRANT pg_read_all_stats TO codeaudit_wal_monitor;
GRANT CONNECT ON DATABASE codeaudit_replay_test TO codeaudit_wal_monitor;
SQL
"${admin[@]}" -d codeaudit_replay_test \
    -c 'GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO codeaudit_wal_monitor' \
    -c 'GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_checkpoint() TO codeaudit_wal_monitor'
export CODEAUDIT_WAL_SYSTEM_IDENTIFIER="$("${admin[@]}" -d postgres -Atc 'SELECT system_identifier FROM pg_control_system()')"
export CODEAUDIT_WAL_PARENT_TIMELINE="$("${admin[@]}" -d postgres -Atc 'SELECT timeline_id FROM pg_control_checkpoint()')"
[[ "$CODEAUDIT_WAL_SYSTEM_IDENTIFIER" =~ ^[0-9]+$ ]]
[[ "$CODEAUDIT_WAL_PARENT_TIMELINE" =~ ^[0-9]+$ ]]

# Two independent data directories on the same disposable runner.
# Do not configure synchronous commits until the standby backup is complete.
"$bindir/pg_basebackup" -D "$fixture/standby" -R -X stream -w \
    -d "host=$fixture/socket port=55432 user=fixture_admin application_name=codeaudit_fixture_standby"
standby_options="-h 127.0.0.1 -p 55433 -k $fixture/socket -c ssl=on -c ssl_cert_file=$fixture/server.pem -c ssl_key_file=$fixture/server.key -c fsync=on -c synchronous_commit=on"
"$bindir/pg_ctl" -D "$fixture/standby" -l "$fixture/standby.log" -w -t 30 \
    -o "$standby_options" start
"${admin[@]}" -d postgres -c "ALTER SYSTEM SET synchronous_standby_names = 'FIRST 1 (codeaudit_fixture_standby)'"
"${admin[@]}" -d postgres -c 'SELECT pg_reload_conf()'
ready=0
for attempt in $(seq 1 30); do
    state=$("${admin[@]}" -d postgres -Atc "SELECT count(*) FROM pg_stat_replication WHERE application_name = 'codeaudit_fixture_standby' AND state = 'streaming' AND sync_state = 'sync'")
    if [[ "$state" == 1 ]]; then ready=1; break; fi
    sleep 1
done
[[ "$ready" == 1 ]]
standby_admin=("$bindir/psql" -X -w -v ON_ERROR_STOP=1 -h "$fixture/socket" -p 55433 -U fixture_admin)
[[ "$("${standby_admin[@]}" -d postgres -Atc 'SELECT pg_is_in_recovery()')" == t ]]
export CODEAUDIT_POSTGRES_FAILOVER_DIGEST="sha256:$(openssl rand -hex 32)"
python tests/integration/test_postgres_failover.py PostgresFailoverTests.test_read_only_standby_rejected -v
python tests/integration/test_postgres_failover.py PostgresFailoverTests.test_reserve_on_primary -v
# Confirm the standby has durably flushed WAL through the acknowledged commit.
lsn=$("${admin[@]}" -d postgres -Atc 'SELECT pg_current_wal_flush_lsn()')
[[ "$lsn" =~ ^[0-9A-F]+/[0-9A-F]+$ ]]
flushed=0
for attempt in $(seq 1 30); do
    state=$("${admin[@]}" -d postgres -Atc "SELECT count(*) FROM pg_stat_replication WHERE application_name = 'codeaudit_fixture_standby' AND state = 'streaming' AND sync_state = 'sync' AND flush_lsn >= '$lsn'::pg_lsn")
    if [[ "$state" == 1 ]]; then flushed=1; break; fi
    sleep 1
done
[[ "$flushed" == 1 ]]
# Wait for replay through the same fixed checkpoint, not a moving target.
export CODEAUDIT_WAL_TEST_LSN="$lsn"
replayed=0
for attempt in $(seq 1 30); do
    state=$("${standby_admin[@]}" -d postgres -Atc "SELECT coalesce(pg_last_wal_replay_lsn() >= '$lsn'::pg_lsn, false)")
    if [[ "$state" == t ]]; then replayed=1; break; fi
    sleep 1
done
[[ "$replayed" == 1 ]]
python tests/integration/test_postgres_wal_live.py WalLiveTest.test_streaming_samples -v
python tests/integration/test_postgres_wal_live.py WalLiveTest.test_monitor_cannot_write_claims -v
# Positive writer-view control before interrupting the replication connection.
python tests/integration/test_postgres_wal_live.py WalLiveTest.test_writer_views_streaming -v

# Restart only the disposable standby with its upstream connection disabled.
# This is a replication disconnect, not a packet-level network partition.
# Do not modify persistent connection settings or downgrade synchronous_commit.
"$bindir/pg_ctl" -D "$fixture/standby" -m fast -w -t 30 stop
"$bindir/pg_ctl" -D "$fixture/standby" -l "$fixture/standby.log" -w -t 30 \
    -o "$standby_options -c primary_conninfo=" start
disconnected=0
for attempt in $(seq 1 30); do
    sender=$("${admin[@]}" -d postgres -Atc "SELECT count(*) FROM pg_stat_replication WHERE application_name = 'codeaudit_fixture_standby'")
    receiver=$("${standby_admin[@]}" -d postgres -Atc "SELECT count(*) FROM pg_stat_wal_receiver")
    if [[ "$sender" == 0 && "$receiver" == 0 ]]; then disconnected=1; break; fi
    sleep 1
done
[[ "$disconnected" == 1 ]]
[[ "$("${admin[@]}" -d postgres -Atc 'SHOW synchronous_commit')" == on ]]
[[ "$("${admin[@]}" -d postgres -Atc 'SHOW synchronous_standby_names')" == 'FIRST 1 (codeaudit_fixture_standby)' ]]
python tests/integration/test_postgres_wal_live.py WalLiveTest.test_writer_views_replication_disconnected -v
# Exercise an actual synchronous commit wait while replication is unavailable.
# Terminate only the fixture worker backend, never a production connection.
export CODEAUDIT_COMMIT_FIXTURE_SOCKET="$fixture/socket"
export CODEAUDIT_COMMIT_FAULT_DIGEST="sha256:$(openssl rand -hex 32)"
python tests/integration/test_postgres_commit_fault_live.py CommitFaultLiveTest.test_unacknowledged_commit_during_replica_disconnect -v
# Pin the new WAL floor, including the locally committed ambiguous claim.
interrupted_lsn=$("${admin[@]}" -d postgres -Atc 'SELECT pg_current_wal_flush_lsn()')
[[ "$interrupted_lsn" =~ ^[0-9A-F]+/[0-9A-F]+$ ]]

# Restore the original startup options and require streaming, synchronous
# flush and replay through the newer ambiguous-commit WAL floor before matching.
"$bindir/pg_ctl" -D "$fixture/standby" -m fast -w -t 30 stop
"$bindir/pg_ctl" -D "$fixture/standby" -l "$fixture/standby.log" -w -t 30 \
    -o "$standby_options" start
restored=0
for attempt in $(seq 1 30); do
    state=$("${admin[@]}" -d postgres -Atc "SELECT count(*) FROM pg_stat_replication WHERE application_name = 'codeaudit_fixture_standby' AND state = 'streaming' AND sync_state = 'sync' AND flush_lsn >= '$interrupted_lsn'::pg_lsn")
    replay=$("${standby_admin[@]}" -d postgres -Atc "SELECT coalesce(pg_last_wal_replay_lsn() >= '$interrupted_lsn'::pg_lsn, false)")
    if [[ "$state" == 1 && "$replay" == t ]]; then restored=1; break; fi
    sleep 1
done
[[ "$restored" == 1 ]]
python tests/integration/test_postgres_wal_live.py WalLiveTest.test_writer_views_streaming -v
python tests/integration/test_postgres_commit_fault_live.py CommitFaultLiveTest.test_recovered_replica_contains_ambiguous_claim -v

# Explicitly fence the old fixture primary before promoting its standby.
"$bindir/pg_ctl" -D "$fixture/data" -m immediate -w -t 30 stop
python tests/integration/test_postgres_failover.py PostgresFailoverTests.test_stopped_primary_denied -v
python tests/integration/test_postgres_wal_live.py WalLiveTest.test_old_primary_unavailable -v
"$bindir/pg_ctl" -D "$fixture/standby" -w -t 30 promote
# Force a checkpoint to expose the new timeline in the control file.
"${standby_admin[@]}" -d postgres -c 'CHECKPOINT'
python tests/integration/test_postgres_wal_live.py WalLiveTest.test_promoted_node_changes_role -v
# Collect the actual promoted timeline history. The fixture's separate shell
# observation is only a test reference from the same source, not a trust anchor.
export CODEAUDIT_HISTORY_DIRECTORY="$fixture/standby/pg_wal"
export CODEAUDIT_HISTORY_CHILD="$("${standby_admin[@]}" -d postgres -Atc 'SELECT timeline_id FROM pg_control_checkpoint()')"
[[ "$CODEAUDIT_HISTORY_CHILD" =~ ^[0-9]+$ ]]
history_file="$CODEAUDIT_HISTORY_DIRECTORY/$(printf '%08X' "$CODEAUDIT_HISTORY_CHILD").history"
[[ -f "$history_file" && ! -L "$history_file" ]]
export CODEAUDIT_HISTORY_FORK="$(awk 'NF && $1 !~ /^#/ {fork=$2} END {print fork}' "$history_file")"
[[ "$CODEAUDIT_HISTORY_FORK" =~ ^[0-9A-F]+/[0-9A-F]+$ ]]
export CODEAUDIT_HISTORY_PIN="sha256:$( { printf 'codeaudit:wal-history:v1:%s:' "$CODEAUDIT_HISTORY_CHILD"; cat "$history_file"; } | sha256sum | cut -d ' ' -f 1)"
python tests/integration/test_postgres_wal_history_live.py -v
unset CODEAUDIT_HISTORY_DIRECTORY CODEAUDIT_HISTORY_CHILD CODEAUDIT_HISTORY_FORK CODEAUDIT_HISTORY_PIN
python tests/integration/test_postgres_failover.py PostgresFailoverTests.test_promoted_standby_preserves_claim -v
python tests/integration/test_postgres_commit_fault_live.py CommitFaultLiveTest.test_promoted_replica_keeps_ambiguous_claim_consumed -v
unset CODEAUDIT_COMMIT_FIXTURE_SOCKET CODEAUDIT_COMMIT_FAULT_DIGEST
unset CODEAUDIT_WAL_MONITOR_PASSWORD CODEAUDIT_WAL_SYSTEM_IDENTIFIER CODEAUDIT_WAL_PARENT_TIMELINE CODEAUDIT_WAL_TEST_LSN
