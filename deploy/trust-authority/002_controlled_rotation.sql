-- Apply after 001 as the same dedicated non-login trusted schema owner.
-- The publisher must not own the schema, table, or function.
BEGIN;
REVOKE INSERT ON TABLE codeaudit_trust.generations FROM codeaudit_trust_publisher;

CREATE FUNCTION codeaudit_trust.rotate(
    p_digest text, p_generation bigint, p_not_before bigint, p_expires_at bigint,
    p_previous_generation bigint, p_previous_digest text
)
RETURNS TABLE (digest text, generation text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $rotation$
BEGIN
    IF p_previous_generation IS NULL
       OR p_previous_generation < 1
       OR p_previous_generation >= 9223372036854775807
       OR p_generation IS NULL
       OR p_digest IS NULL
       OR p_previous_digest IS NULL
       OR p_not_before IS NULL
       OR p_expires_at IS NULL THEN
        RETURN;
    END IF;
    IF p_generation <> p_previous_generation + 1
       OR p_digest = p_previous_digest
       OR length(p_digest) <> 71
       OR p_digest COLLATE "C" !~ '^sha256:[0-9a-f]{64}$'
       OR p_not_before < 0
       OR p_expires_at <= p_not_before
       OR p_expires_at > 253402300799 THEN
        RETURN;
    END IF;
    -- Both concurrent successors target the same unique generation.
    -- No direct table INSERT is available to the publisher.
    RETURN QUERY
        INSERT INTO codeaudit_trust.generations AS g
            (digest, generation, not_before, expires_at)
        SELECT p_digest, p_generation, p_not_before, p_expires_at
        FROM codeaudit_trust.generations AS previous
        WHERE previous.generation = p_previous_generation
          AND previous.digest = p_previous_digest
          AND previous.generation = (
              SELECT max(history.generation) FROM codeaudit_trust.generations AS history
          )
        ON CONFLICT DO NOTHING
        RETURNING g.digest, g.generation::text;
END;
$rotation$;

REVOKE ALL ON FUNCTION codeaudit_trust.rotate(text, bigint, bigint, bigint, bigint, text)
    FROM PUBLIC, codeaudit_trust_reader, codeaudit_trust_publisher;
GRANT EXECUTE ON FUNCTION codeaudit_trust.rotate(text, bigint, bigint, bigint, bigint, text)
    TO codeaudit_trust_publisher;
COMMIT;
