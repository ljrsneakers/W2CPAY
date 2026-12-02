\set ON_ERROR_STOP on
BEGIN;

DO $test$
DECLARE unsafe_roles text;
BEGIN
  SELECT string_agg(rolname, ',' ORDER BY rolname)
  INTO unsafe_roles
  FROM pg_catalog.pg_roles
  WHERE rolname IN (
    'w2cpay_table_owner',
    'w2cpay_restore_marker',
    'w2cpay_restore_verifier',
    'w2cpay_restore_approver',
    'w2cpay_restore_exporter',
    'w2cpay_restore_drill_exporter'
  )
  AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR
       rolreplication OR rolbypassrls OR rolinherit);

  IF unsafe_roles IS NOT NULL THEN
    RAISE EXCEPTION 'unsafe restore capability attributes: %', unsafe_roles;
  END IF;

  IF (SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN (
    'w2cpay_table_owner', 'w2cpay_restore_marker',
    'w2cpay_restore_verifier', 'w2cpay_restore_approver',
    'w2cpay_restore_exporter', 'w2cpay_restore_drill_exporter'
  )) <> 6 THEN
    RAISE EXCEPTION 'restore capability role set is incomplete';
  END IF;
END
$test$;

DO $test$
DECLARE marker_definition text;
DECLARE approval_definition text;
BEGIN
  marker_definition := pg_catalog.pg_get_functiondef(
    'infra.mark_restore_candidate_v2(uuid,text,character varying,timestamp with time zone,timestamp with time zone,bigint,bigint,integer,text,bytea,bytea)'::regprocedure
  );
  approval_definition := pg_catalog.pg_get_functiondef(
    'infra.approve_restore_manifest_v2_v1(uuid,uuid,text,bytea,bytea)'::regprocedure
  );
  IF marker_definition NOT LIKE '%result_version=48%'
     OR marker_definition NOT LIKE '%,48,p_chunk_size,%'
     OR approval_definition NOT LIKE '%result_version=48%'
     OR marker_definition LIKE '%result_version=47%'
     OR approval_definition LIKE '%result_version=47%' THEN
    RAISE EXCEPTION 'restore V2 functions are not pinned to clean schema 48';
  END IF;
END
$test$;

-- NOINHERIT on a capability does not prevent a LOGIN member from receiving
-- that capability.  This guards the one-role-per-DSN execution contract.
CREATE ROLE w2cpay_restore_v48_login_test LOGIN NOSUPERUSER NOINHERIT;
GRANT w2cpay_restore_marker TO w2cpay_restore_v48_login_test
  WITH ADMIN FALSE, INHERIT TRUE, SET FALSE;

DO $test$
BEGIN
  IF NOT pg_catalog.pg_has_role(
    'w2cpay_restore_v48_login_test', 'w2cpay_restore_marker', 'USAGE'
  ) THEN
    RAISE EXCEPTION 'LOGIN cannot inherit its single restore capability';
  END IF;
END
$test$;

ROLLBACK;
\echo '056_restore_capability_role_hardening.sql: PASS'
