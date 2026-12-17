-- Metadata only. Dedicated protected database and non-login owner required.
-- Pre-create a separate NOINHERIT codeaudit_fence_reader role.
-- No runtime publication role or provider enforcement is installed here.
BEGIN;
CREATE SCHEMA codeaudit_fence;
REVOKE ALL ON SCHEMA codeaudit_fence FROM PUBLIC;
CREATE TABLE codeaudit_fence.hold_snapshots (
    namespace text COLLATE "C" NOT NULL CHECK (
        length(namespace) = 71 AND namespace ~ '^sha256:[0-9a-f]{64}$'),
    hold_id text COLLATE "C" NOT NULL CHECK (
        length(hold_id) = 71 AND hold_id ~ '^sha256:[0-9a-f]{64}$'),
    resource_pin text COLLATE "C" NOT NULL CHECK (
        length(resource_pin) = 71 AND resource_pin ~ '^sha256:[0-9a-f]{64}$'),
    plan_pin text COLLATE "C" NOT NULL CHECK (
        length(plan_pin) = 71 AND plan_pin ~ '^sha256:[0-9a-f]{64}$'),
    revision bigint NOT NULL CHECK (revision > 0),
    active boolean NOT NULL,
    power_off boolean NOT NULL,
    restart_inhibited boolean NOT NULL,
    write_access_revoked boolean NOT NULL,
    PRIMARY KEY (namespace, hold_id, revision)
);
REVOKE ALL ON TABLE codeaudit_fence.hold_snapshots FROM PUBLIC, codeaudit_fence_reader;
GRANT USAGE ON SCHEMA codeaudit_fence TO codeaudit_fence_reader;
GRANT SELECT ON TABLE codeaudit_fence.hold_snapshots TO codeaudit_fence_reader;
COMMIT;
-- Owner-only fixture/bootstrap writes. Do not deploy as a provider ledger:
-- the owner can rewrite history, and publication ordering/liveness are not
-- enforced by this migration. A dedicated controlled publisher is outstanding.
