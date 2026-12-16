-- Run once as a dedicated trusted owner in a fresh independent database.
-- codeaudit_replay_worker must be pre-created by the deployment administrator.
-- Do not use IF NOT EXISTS: an unexpected existing schema is a provisioning error.
BEGIN;
CREATE SCHEMA codeaudit_replay;
REVOKE ALL ON SCHEMA codeaudit_replay FROM PUBLIC;
CREATE TABLE codeaudit_replay.manifest_claims (
    digest text COLLATE "C" PRIMARY KEY,
    CONSTRAINT manifest_digest_shape CHECK (
        length(digest) = 71 AND digest ~ '^sha256:[0-9a-f]{64}$'
    )
);
REVOKE ALL ON TABLE codeaudit_replay.manifest_claims FROM PUBLIC;
REVOKE ALL ON TABLE codeaudit_replay.manifest_claims FROM codeaudit_replay_worker;
GRANT USAGE ON SCHEMA codeaudit_replay TO codeaudit_replay_worker;
GRANT INSERT (digest), SELECT (digest)
    ON TABLE codeaudit_replay.manifest_claims TO codeaudit_replay_worker;
COMMIT;
