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
for binary in initdb pg_ctl psql; do
    test -x "$bindir/$binary"
done
fixture="$(mktemp -d "${RUNNER_TEMP:?}/codeaudit-pg.XXXXXXXX")"
cleanup() {
    local result=$?
    trap - EXIT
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
hostssl codeaudit_replay_test codeaudit_replay_worker 127.0.0.1/32 scram-sha-256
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
python -m unittest discover -s tests/integration -p test_postgres_live.py -v

# Exercise actual crash recovery, not a clean restart or a mocked outage.
# The only cluster stopped here is the freshly created private fixture.
export CODEAUDIT_POSTGRES_RECOVERY_DIGEST="sha256:$(openssl rand -hex 32)"
python -m unittest discover -s tests/integration -p test_postgres_recovery.py -k test_before_crash -v
"$bindir/pg_ctl" -D "$fixture/data" -m immediate -w -t 30 stop
python -m unittest discover -s tests/integration -p test_postgres_recovery.py -k test_during_outage -v
"$bindir/pg_ctl" -D "$fixture/data" -l "$fixture/server.log" -w -t 30 \
    -o "-h 127.0.0.1 -p 55432 -k $fixture/socket -c ssl=on -c ssl_cert_file=$fixture/server.pem -c ssl_key_file=$fixture/server.key -c password_encryption=scram-sha-256 -c fsync=on -c synchronous_commit=on" start
python -m unittest discover -s tests/integration -p test_postgres_recovery.py -k test_after_recovery -v
