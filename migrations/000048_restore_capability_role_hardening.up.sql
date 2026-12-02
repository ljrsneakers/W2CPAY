-- Restore capabilities are privilege containers, never identities.  Keep them
-- unable to acquire cluster-wide powers or inherit privileges from an
-- accidentally granted parent role.  LOGIN principals may still inherit one
-- capability through their membership grant; NOINHERIT here applies to the
-- capability role's own memberships, not to its members.
BEGIN;

ALTER ROLE w2cpay_restore_marker
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_restore_verifier
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_restore_approver
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_restore_exporter
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_restore_drill_exporter
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE w2cpay_table_owner
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;

-- Historical V47 restore evidence remains immutable and readable.  New
-- manifests must bind the post-hardening schema version, and only clean V48
-- may be marked or promoted.
ALTER TABLE infra.restore_manifest_v2_runs
  DROP CONSTRAINT restore_manifest_v2_runs_schema_version_check;
ALTER TABLE infra.restore_manifest_v2_runs
  ADD CONSTRAINT restore_manifest_v2_runs_schema_version_check
  CHECK (schema_version IN (47, 48));

DO $upgrade_restore_functions$
DECLARE
  definition text;
  upgraded text;
BEGIN
  definition := pg_catalog.pg_get_functiondef(
    'infra.mark_restore_candidate_v2(uuid,text,character varying,timestamp with time zone,timestamp with time zone,bigint,bigint,integer,text,bytea,bytea)'::regprocedure
  );
  upgraded := replace(definition, 'result_version=47', 'result_version=48');
  upgraded := replace(upgraded, 'clean schema 47 required', 'clean schema 48 required');
  upgraded := replace(upgraded, ',47,p_chunk_size,', ',48,p_chunk_size,');
  IF upgraded = definition OR upgraded LIKE '%result_version=47%'
     OR upgraded LIKE '%,47,p_chunk_size,%' THEN
    RAISE EXCEPTION 'unexpected V47 marker function definition';
  END IF;
  EXECUTE upgraded;

  definition := pg_catalog.pg_get_functiondef(
    'infra.approve_restore_manifest_v2_v1(uuid,uuid,text,bytea,bytea)'::regprocedure
  );
  upgraded := replace(definition, 'result_version=47', 'result_version=48');
  IF upgraded = definition OR upgraded LIKE '%result_version=47%' THEN
    RAISE EXCEPTION 'unexpected V47 approval function definition';
  END IF;
  EXECUTE upgraded;
END
$upgrade_restore_functions$;

COMMIT;
