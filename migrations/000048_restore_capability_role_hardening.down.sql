-- Rollback restores only the pre-v48 INHERIT attribute.  The other safe
-- attributes already predated v48 and must not be weakened by a rollback.
BEGIN;

DO $downgrade_restore_functions$
DECLARE
  definition text;
  downgraded text;
BEGIN
  IF EXISTS (SELECT 1 FROM infra.restore_manifest_v2_runs WHERE schema_version = 48) THEN
    RAISE EXCEPTION 'cannot downgrade while V48 restore manifests exist';
  END IF;

  definition := pg_catalog.pg_get_functiondef(
    'infra.mark_restore_candidate_v2(uuid,text,character varying,timestamp with time zone,timestamp with time zone,bigint,bigint,integer,text,bytea,bytea)'::regprocedure
  );
  downgraded := replace(definition, 'result_version=48', 'result_version=47');
  downgraded := replace(downgraded, 'clean schema 48 required', 'clean schema 47 required');
  downgraded := replace(downgraded, ',48,p_chunk_size,', ',47,p_chunk_size,');
  IF downgraded = definition THEN
    RAISE EXCEPTION 'unexpected V48 marker function definition';
  END IF;
  EXECUTE downgraded;

  definition := pg_catalog.pg_get_functiondef(
    'infra.approve_restore_manifest_v2_v1(uuid,uuid,text,bytea,bytea)'::regprocedure
  );
  downgraded := replace(definition, 'result_version=48', 'result_version=47');
  IF downgraded = definition THEN
    RAISE EXCEPTION 'unexpected V48 approval function definition';
  END IF;
  EXECUTE downgraded;
END
$downgrade_restore_functions$;

ALTER TABLE infra.restore_manifest_v2_runs
  DROP CONSTRAINT restore_manifest_v2_runs_schema_version_check;
ALTER TABLE infra.restore_manifest_v2_runs
  ADD CONSTRAINT restore_manifest_v2_runs_schema_version_check
  CHECK (schema_version = 47);

ALTER ROLE w2cpay_restore_marker INHERIT;
ALTER ROLE w2cpay_restore_verifier INHERIT;
ALTER ROLE w2cpay_restore_approver INHERIT;
ALTER ROLE w2cpay_restore_exporter INHERIT;
ALTER ROLE w2cpay_restore_drill_exporter INHERIT;
-- w2cpay_table_owner was already NOINHERIT before v48.

COMMIT;
