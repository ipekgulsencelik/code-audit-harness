-- Apply after 001 as the same protected non-login owner.
-- Pre-create a separate NOINHERIT codeaudit_fence_publisher role.
-- Published metadata only; no provider operation or admission permission.
BEGIN;
REVOKE ALL ON TABLE codeaudit_fence.hold_snapshots
    FROM PUBLIC, codeaudit_fence_publisher;
GRANT USAGE ON SCHEMA codeaudit_fence TO codeaudit_fence_publisher;

CREATE FUNCTION codeaudit_fence.advance(
    p_namespace text, p_hold_id text, p_resource_pin text, p_plan_pin text,
    p_old_revision bigint, p_old_active boolean, p_old_power_off boolean,
    p_old_restart_inhibited boolean, p_old_write_access_revoked boolean,
    p_revision bigint, p_active boolean, p_power_off boolean,
    p_restart_inhibited boolean, p_write_access_revoked boolean
)
RETURNS TABLE (namespace text, hold_id text, resource_pin text, plan_pin text,
               revision text, active text, power_off text, restart_inhibited text,
               write_access_revoked text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $advance$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR pg_is_in_recovery()
       OR p_namespace IS NULL OR p_hold_id IS NULL
       OR p_resource_pin IS NULL OR p_plan_pin IS NULL
       OR p_old_revision IS NULL OR p_revision IS NULL
       OR p_old_active IS DISTINCT FROM true
       OR p_old_power_off IS NULL OR p_old_restart_inhibited IS NULL
       OR p_old_write_access_revoked IS NULL
       OR p_active IS NULL OR p_power_off IS NULL
       OR p_restart_inhibited IS NULL OR p_write_access_revoked IS NULL
       OR p_old_revision < 1 OR p_old_revision >= 9223372036854775807 THEN
        RETURN;
    END IF;
    IF p_revision <> p_old_revision + 1 THEN
        RETURN;
    END IF;
    RETURN QUERY
        INSERT INTO codeaudit_fence.hold_snapshots AS h
            (namespace, hold_id, resource_pin, plan_pin, revision, active,
             power_off, restart_inhibited, write_access_revoked)
        SELECT p_namespace, p_hold_id, p_resource_pin, p_plan_pin, p_revision,
               p_active, p_power_off, p_restart_inhibited, p_write_access_revoked
        FROM codeaudit_fence.hold_snapshots AS old
        WHERE old.namespace = p_namespace AND old.hold_id = p_hold_id
          AND old.resource_pin = p_resource_pin AND old.plan_pin = p_plan_pin
          AND old.revision = p_old_revision AND old.active = p_old_active
          AND old.power_off = p_old_power_off
          AND old.restart_inhibited = p_old_restart_inhibited
          AND old.write_access_revoked = p_old_write_access_revoked
          AND old.revision = (
              SELECT max(latest.revision) FROM codeaudit_fence.hold_snapshots AS latest
              WHERE latest.namespace = p_namespace AND latest.hold_id = p_hold_id
          )
        ON CONFLICT DO NOTHING
        RETURNING h.namespace, h.hold_id, h.resource_pin, h.plan_pin, h.revision::text,
                  h.active::text, h.power_off::text, h.restart_inhibited::text,
                  h.write_access_revoked::text;
END;
$advance$;
REVOKE ALL ON FUNCTION codeaudit_fence.advance(
    text, text, text, text, bigint, boolean, boolean, boolean, boolean,
    bigint, boolean, boolean, boolean, boolean
) FROM PUBLIC, codeaudit_fence_reader, codeaudit_fence_publisher;
GRANT EXECUTE ON FUNCTION codeaudit_fence.advance(
    text, text, text, text, bigint, boolean, boolean, boolean, boolean,
    bigint, boolean, boolean, boolean, boolean
) TO codeaudit_fence_publisher;
COMMIT;
-- Reviewed bootstrap is owner-only. Never reset/reuse a hold identity.
-- Publisher can append to any bootstrapped hold in this database.
-- Keep database/roles dedicated to one protected provider scope.
