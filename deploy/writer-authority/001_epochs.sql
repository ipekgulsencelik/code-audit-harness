-- Apply as a dedicated non-login owner in a protected control-plane database.
-- Pre-create distinct NOINHERIT codeaudit_writer_reader/publisher roles.
-- Metadata only: this does not fence or authorize any physical writer.
BEGIN;
CREATE SCHEMA codeaudit_writer;
REVOKE ALL ON SCHEMA codeaudit_writer FROM PUBLIC;
CREATE TABLE codeaudit_writer.epochs (
    namespace text COLLATE "C" NOT NULL CHECK (
        length(namespace) = 71 AND namespace ~ '^sha256:[0-9a-f]{64}$'),
    epoch bigint NOT NULL CHECK (epoch > 0),
    timeline bigint NOT NULL CHECK (timeline BETWEEN 1 AND 4294967295),
    primary_id text COLLATE "C" NOT NULL CHECK (
        primary_id ~ '^[a-zA-Z0-9_-]{1,64}$'),
    standby_id text COLLATE "C" NOT NULL CHECK (
        standby_id ~ '^[a-zA-Z0-9_-]{1,64}$' AND standby_id <> primary_id),
    checkpoint text COLLATE "C" NOT NULL CHECK (
        length(checkpoint) = 71 AND checkpoint ~ '^sha256:[0-9a-f]{64}$'),
    PRIMARY KEY (namespace, epoch)
);
REVOKE ALL ON TABLE codeaudit_writer.epochs
    FROM PUBLIC, codeaudit_writer_reader, codeaudit_writer_publisher;
GRANT USAGE ON SCHEMA codeaudit_writer TO codeaudit_writer_reader, codeaudit_writer_publisher;
GRANT SELECT ON TABLE codeaudit_writer.epochs TO codeaudit_writer_reader;

CREATE FUNCTION codeaudit_writer.advance(
    p_namespace text, p_old_epoch bigint, p_old_timeline bigint,
    p_old_primary text, p_old_standby text, p_old_checkpoint text,
    p_epoch bigint, p_timeline bigint, p_primary text, p_standby text, p_checkpoint text
)
RETURNS TABLE (namespace text, epoch text, timeline text, primary_id text,
               standby_id text, checkpoint text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $advance$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR p_namespace IS NULL OR p_old_epoch IS NULL OR p_old_timeline IS NULL
       OR p_old_primary IS NULL OR p_old_standby IS NULL OR p_old_checkpoint IS NULL
       OR p_epoch IS NULL OR p_timeline IS NULL OR p_primary IS NULL
       OR p_standby IS NULL OR p_checkpoint IS NULL
       OR p_old_epoch < 1 OR p_old_epoch >= 9223372036854775807 THEN
        RETURN;
    END IF;
    IF p_epoch <> p_old_epoch + 1 OR p_timeline <= p_old_timeline
       OR p_timeline > 4294967295 OR p_primary <> p_old_standby
       OR p_standby = p_old_primary OR p_primary = p_standby
       OR p_standby COLLATE "C" !~ '^[a-zA-Z0-9_-]{1,64}$'
       OR length(p_checkpoint) <> 71
       OR p_checkpoint COLLATE "C" !~ '^sha256:[0-9a-f]{64}$' THEN
        RETURN;
    END IF;
    RETURN QUERY
        INSERT INTO codeaudit_writer.epochs AS e
            (namespace, epoch, timeline, primary_id, standby_id, checkpoint)
        SELECT p_namespace, p_epoch, p_timeline, p_primary, p_standby, p_checkpoint
        FROM codeaudit_writer.epochs AS old
        WHERE old.namespace = p_namespace AND old.epoch = p_old_epoch
          AND old.timeline = p_old_timeline AND old.primary_id = p_old_primary
          AND old.standby_id = p_old_standby AND old.checkpoint = p_old_checkpoint
          AND old.epoch = (SELECT max(h.epoch) FROM codeaudit_writer.epochs AS h
                           WHERE h.namespace = p_namespace)
        ON CONFLICT DO NOTHING
        RETURNING e.namespace, e.epoch::text, e.timeline::text,
                  e.primary_id, e.standby_id, e.checkpoint;
END;
$advance$;
REVOKE ALL ON FUNCTION codeaudit_writer.advance(
    text, bigint, bigint, text, text, text, bigint, bigint, text, text, text
) FROM PUBLIC, codeaudit_writer_reader, codeaudit_writer_publisher;
GRANT EXECUTE ON FUNCTION codeaudit_writer.advance(
    text, bigint, bigint, text, text, text, bigint, bigint, text, text, text
) TO codeaudit_writer_publisher;
COMMIT;
-- Explicit reviewed bootstrap by owner only; no automatic namespace reset.
