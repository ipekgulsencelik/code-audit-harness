-- Apply as a dedicated trusted owner in an independently protected database.
-- Pre-create distinct NOINHERIT reader and publisher roles.
BEGIN;
CREATE SCHEMA codeaudit_trust;
REVOKE ALL ON SCHEMA codeaudit_trust FROM PUBLIC;
CREATE TABLE codeaudit_trust.generations (
    generation bigint PRIMARY KEY CHECK (generation > 0),
    digest text COLLATE "C" NOT NULL UNIQUE
        CHECK (length(digest) = 71 AND digest ~ '^sha256:[0-9a-f]{64}$'),
    not_before bigint NOT NULL CHECK (not_before >= 0),
    expires_at bigint NOT NULL CHECK (
        expires_at > not_before AND expires_at <= 253402300799
    )
);
REVOKE ALL ON TABLE codeaudit_trust.generations FROM PUBLIC;
REVOKE ALL ON TABLE codeaudit_trust.generations FROM codeaudit_trust_reader, codeaudit_trust_publisher;
GRANT USAGE ON SCHEMA codeaudit_trust TO codeaudit_trust_reader, codeaudit_trust_publisher;
GRANT SELECT ON TABLE codeaudit_trust.generations TO codeaudit_trust_reader;
GRANT SELECT, INSERT ON TABLE codeaudit_trust.generations TO codeaudit_trust_publisher;
COMMIT;
-- Bootstrap generation 1 explicitly as trusted owner, with reviewed metadata.
-- No automatic bootstrap or fallback after loss of the authority.
