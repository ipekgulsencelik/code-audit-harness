-- Experimental unified authority database only. Apply AFTER trust 001/002
-- and replay 001, under the same dedicated non-login owner of both schemas.
-- Pre-create codeaudit_admission_worker. Never deploy as a parallel replay
-- namespace: production cutover must fence and migrate all previous claims.
BEGIN;
REVOKE INSERT (digest) ON codeaudit_replay.manifest_claims FROM codeaudit_replay_worker;

CREATE TABLE codeaudit_trust.admission_bindings (
    manifest_digest text COLLATE "C" PRIMARY KEY
        REFERENCES codeaudit_replay.manifest_claims(digest),
    trust_generation bigint NOT NULL REFERENCES codeaudit_trust.generations(generation),
    earliest bigint NOT NULL CHECK (earliest >= 0),
    latest bigint NOT NULL CHECK (latest >= earliest AND latest <= 253402300799
                                  AND latest - earliest <= 2)
);
REVOKE ALL ON TABLE codeaudit_trust.admission_bindings FROM PUBLIC,
    codeaudit_admission_worker, codeaudit_trust_reader, codeaudit_trust_publisher,
    codeaudit_replay_worker;

CREATE FUNCTION codeaudit_trust.reserve_bound(
    p_manifest text, p_digest text, p_generation bigint,
    p_not_before bigint, p_expires_at bigint, p_earliest bigint, p_latest bigint
)
RETURNS TABLE (manifest_digest text, trust_digest text, trust_generation text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $reservation$
DECLARE
    selected codeaudit_trust.generations%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR p_manifest IS NULL OR p_digest IS NULL OR p_generation IS NULL
       OR p_not_before IS NULL OR p_expires_at IS NULL
       OR p_earliest IS NULL OR p_latest IS NULL THEN
        RETURN;
    END IF;
    IF length(p_manifest) <> 71 OR p_manifest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR p_generation < 1
       OR p_earliest < 0 OR p_latest > 253402300799
       OR p_latest < p_earliest OR p_earliest < p_not_before
       OR p_latest >= p_expires_at THEN
        RETURN;
    END IF;
    -- Separate overflow-safe interval check after the range validation.
    IF p_latest - p_earliest > 2 THEN
        RETURN;
    END IF;
    -- SHARE conflicts with the ROW EXCLUSIVE lock taken by generation INSERT.
    -- Hold it to transaction end; the following read uses a fresh RC snapshot.
    LOCK TABLE codeaudit_trust.generations IN SHARE MODE;
    SELECT g.* INTO selected FROM codeaudit_trust.generations AS g
        ORDER BY g.generation DESC LIMIT 1;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF selected.generation <> p_generation OR selected.digest <> p_digest
       OR selected.not_before <> p_not_before OR selected.expires_at <> p_expires_at THEN
        RETURN;
    END IF;
    INSERT INTO codeaudit_replay.manifest_claims (digest)
        VALUES (p_manifest) ON CONFLICT (digest) DO NOTHING;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    INSERT INTO codeaudit_trust.admission_bindings
        (manifest_digest, trust_generation, earliest, latest)
        VALUES (p_manifest, p_generation, p_earliest, p_latest);
    RETURN QUERY SELECT p_manifest, selected.digest, selected.generation::text;
END;
$reservation$;

REVOKE ALL ON FUNCTION codeaudit_trust.reserve_bound(text, text, bigint, bigint, bigint, bigint, bigint)
    FROM PUBLIC, codeaudit_admission_worker, codeaudit_trust_reader, codeaudit_trust_publisher,
    codeaudit_replay_worker;
GRANT USAGE ON SCHEMA codeaudit_trust TO codeaudit_admission_worker;
GRANT EXECUTE ON FUNCTION codeaudit_trust.reserve_bound(text, text, bigint, bigint, bigint, bigint, bigint)
    TO codeaudit_admission_worker;
COMMIT;
