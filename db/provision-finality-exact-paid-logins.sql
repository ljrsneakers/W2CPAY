\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

-- Pre-cutover credential provisioning for the three direct, isolated
-- finality exact-paid runtime identities. Schema57 grants their exact
-- capabilities later; this file never grants a database, schema, relation,
-- sequence, routine, role-membership, CREATE, or TEMPORARY privilege.
\getenv admission_password W2CPAY_DB_FA_ADMISSION_PASSWORD
\getenv fence_password W2CPAY_DB_FA_FENCE_CONSUMPTION_PASSWORD
\getenv workflow_password W2CPAY_DB_FA_EXACT_PAID_WORKFLOW_PASSWORD

\if :{?admission_password}
\else
  \echo 'W2CPAY_DB_FA_ADMISSION_PASSWORD is required'
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid finality exact-paid secret configuration'; END $configuration_error$;
\endif
\if :{?fence_password}
\else
  \echo 'W2CPAY_DB_FA_FENCE_CONSUMPTION_PASSWORD is required'
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid finality exact-paid secret configuration'; END $configuration_error$;
\endif
\if :{?workflow_password}
\else
  \echo 'W2CPAY_DB_FA_EXACT_PAID_WORKFLOW_PASSWORD is required'
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid finality exact-paid secret configuration'; END $configuration_error$;
\endif

SELECT
  length(:'admission_password') BETWEEN 32 AND 128
    AND :'admission_password' ~ '^[A-Za-z0-9._~-]+$' AS admission_password_ok,
  length(:'fence_password') BETWEEN 32 AND 128
    AND :'fence_password' ~ '^[A-Za-z0-9._~-]+$' AS fence_password_ok,
  length(:'workflow_password') BETWEEN 32 AND 128
    AND :'workflow_password' ~ '^[A-Za-z0-9._~-]+$' AS workflow_password_ok,
  :'admission_password' <> :'fence_password'
    AND :'admission_password' <> :'workflow_password'
    AND :'fence_password' <> :'workflow_password' AS passwords_distinct
\gset

\if :admission_password_ok
\else
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid admission database password'; END $configuration_error$;
\endif
\if :fence_password_ok
\else
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid fence-consumption database password'; END $configuration_error$;
\endif
\if :workflow_password_ok
\else
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid exact-paid workflow database password'; END $configuration_error$;
\endif
\if :passwords_distinct
\else
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'finality exact-paid database passwords must be distinct'; END $configuration_error$;
\endif

SET statement_timeout = '30s';
SET lock_timeout = '5s';
SET idle_in_transaction_session_timeout = '20s';
SET password_encryption = 'scram-sha-256';
SET application_name = 'w2cpay/finality-exact-paid-login-provision';
SET search_path = pg_catalog;

BEGIN;

DO $assert_provisioning_authority$
DECLARE
  direct_superuser boolean;
  migration_version bigint;
  migration_dirty boolean;
BEGIN
  SELECT role_state.rolsuper
  INTO direct_superuser
  FROM pg_catalog.pg_roles AS role_state
  WHERE role_state.rolname = session_user
    AND current_user = session_user;

  IF direct_superuser IS DISTINCT FROM true THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='finality exact-paid LOGIN provisioning requires a direct superuser session';
  END IF;
  IF pg_catalog.current_setting('max_prepared_transactions')::integer <> 0 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='finality exact-paid LOGIN provisioning requires max_prepared_transactions=0';
  END IF;
  IF pg_catalog.current_setting('password_encryption') <> 'scram-sha-256' THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='finality exact-paid LOGIN provisioning requires SCRAM';
  END IF;

  SELECT version, dirty
  INTO migration_version, migration_dirty
  FROM public.schema_migrations;
  IF NOT FOUND OR migration_version <> 56 OR migration_dirty THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='finality exact-paid LOGIN provisioning requires clean Schema56';
  END IF;
  IF pg_catalog.to_regprocedure(
    'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v28_exact_paid_v1(text,text)'
  ) IS NOT NULL THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='finality exact-paid LOGIN provisioning must precede Schema57';
  END IF;
END
$assert_provisioning_authority$;

DO $create_login_identities_disabled$
DECLARE
  role_name text;
BEGIN
  FOREACH role_name IN ARRAY ARRAY[
    'w2cpay_fa_admission_login',
    'w2cpay_fa_fence_consumption_login',
    'w2cpay_fa_exact_paid_workflow_login'
  ]
  LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=role_name
    ) THEN
      EXECUTE pg_catalog.format(
        'CREATE ROLE %I NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB ' ||
        'NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1',
        role_name
      );
    END IF;
    EXECUTE pg_catalog.format(
      'ALTER ROLE %I NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB ' ||
      'NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 ' ||
      'PASSWORD NULL VALID UNTIL ''infinity''',
      role_name
    );
    EXECUTE pg_catalog.format('ALTER ROLE %I RESET ALL', role_name);
    EXECUTE pg_catalog.format(
      'ALTER ROLE %I SET search_path = pg_catalog', role_name
    );
  END LOOP;
END
$create_login_identities_disabled$;

-- PostgreSQL grants TEMPORARY to PUBLIC by default. Effective runtime
-- privilege, not merely direct ACL, is the boundary, so remove that ambient
-- capability before the three LOGINs can be enabled. Existing W2C runtime
-- roles do not use temporary tables; migration/admin sessions retain owner
-- authority independently of PUBLIC.
SELECT pg_catalog.format(
  'REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database()
) \gexec

DO $assert_empty_authorization_graph$
DECLARE
  managed_oids oid[];
BEGIN
  SELECT pg_catalog.array_agg(role_state.oid ORDER BY role_state.rolname)
  INTO managed_oids
  FROM pg_catalog.pg_roles AS role_state
  WHERE role_state.rolname IN (
    'w2cpay_fa_admission_login',
    'w2cpay_fa_fence_consumption_login',
    'w2cpay_fa_exact_paid_workflow_login'
  );

  IF pg_catalog.cardinality(managed_oids) <> 3 THEN
    RAISE EXCEPTION 'finality exact-paid LOGIN identity creation failed';
  END IF;
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_auth_members AS membership
    WHERE membership.member=ANY(managed_oids)
       OR membership.roleid=ANY(managed_oids)
       OR membership.grantor=ANY(managed_oids)
  ) THEN
    RAISE EXCEPTION 'a finality exact-paid LOGIN has role membership authority';
  END IF;
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_shdepend AS dependency
    WHERE dependency.refclassid='pg_catalog.pg_authid'::regclass
      AND dependency.refobjid=ANY(managed_oids)
      AND dependency.deptype IN ('a','o')
  ) THEN
    RAISE EXCEPTION 'a finality exact-paid LOGIN owns an object or has a direct ACL';
  END IF;
  IF pg_catalog.has_database_privilege('public',current_database(),'CONNECT') THEN
    RAISE EXCEPTION 'PUBLIC CONNECT must be revoked before finality exact-paid provisioning';
  END IF;
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.unnest(ARRAY[
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    ]) AS managed(role_name)
    WHERE pg_catalog.has_database_privilege(managed.role_name,current_database(),'CONNECT,CREATE,TEMPORARY')
       OR pg_catalog.has_schema_privilege(managed.role_name,'public','USAGE,CREATE')
  ) THEN
    RAISE EXCEPTION 'a finality exact-paid LOGIN is reachable before Schema57';
  END IF;
END
$assert_empty_authorization_graph$;

SELECT pg_catalog.format(
  'ALTER ROLE w2cpay_fa_admission_login PASSWORD %L', :'admission_password'
) \gexec
SELECT pg_catalog.format(
  'ALTER ROLE w2cpay_fa_fence_consumption_login PASSWORD %L', :'fence_password'
) \gexec
SELECT pg_catalog.format(
  'ALTER ROLE w2cpay_fa_exact_paid_workflow_login PASSWORD %L', :'workflow_password'
) \gexec

ALTER ROLE w2cpay_fa_admission_login LOGIN;
ALTER ROLE w2cpay_fa_fence_consumption_login LOGIN;
ALTER ROLE w2cpay_fa_exact_paid_workflow_login LOGIN;

DO $assert_final_login_posture$
BEGIN
  IF (
    SELECT count(*)
    FROM pg_catalog.pg_roles AS role_state
    JOIN pg_catalog.pg_authid AS auth_state ON auth_state.oid=role_state.oid
    WHERE role_state.rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    )
      AND role_state.rolcanlogin
      AND NOT role_state.rolinherit
      AND NOT role_state.rolsuper
      AND NOT role_state.rolcreatedb
      AND NOT role_state.rolcreaterole
      AND NOT role_state.rolreplication
      AND NOT role_state.rolbypassrls
      AND role_state.rolconnlimit=-1
      AND role_state.rolvaliduntil='infinity'::timestamptz
      AND role_state.rolconfig IS NOT DISTINCT FROM ARRAY['search_path=pg_catalog']::text[]
      AND auth_state.rolpassword LIKE 'SCRAM-SHA-256$%'
  ) <> 3 THEN
    RAISE EXCEPTION 'finality exact-paid LOGIN posture is not exact';
  END IF;
END
$assert_final_login_posture$;

COMMIT;

\set admission_password ''
\set fence_password ''
\set workflow_password ''
\set QUIET off
\echo 'W2C Crypto Pay finality exact-paid LOGIN principals provisioned for Schema57.'
