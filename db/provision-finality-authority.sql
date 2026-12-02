\set ON_ERROR_STOP on
\set QUIET on
\set VERBOSITY terse
\set ECHO none

-- Credentials are provisioned by provision-finality-exact-paid-logins.sql.
-- This separate transaction assigns only the exact principal and business
-- root bindings required by Schema57; it never changes a role or grants ACLs.
\getenv principal_id W2CPAY_FA_PRINCIPAL_ID
\getenv business_root_id W2CPAY_FA_BUSINESS_ROOT_ID

\if :{?principal_id}
\else
  \echo 'W2CPAY_FA_PRINCIPAL_ID is required'
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid finality authority binding configuration'; END $configuration_error$;
\endif
\if :{?business_root_id}
\else
  \echo 'W2CPAY_FA_BUSINESS_ROOT_ID is required'
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid finality authority binding configuration'; END $configuration_error$;
\endif

SELECT
  :'principal_id' ~ '^[a-z0-9][a-z0-9._:-]{2,127}$' AS principal_id_ok,
  :'business_root_id' ~ '^[a-z0-9][a-z0-9._:-]{2,127}$' AS business_root_id_ok
\gset
\if :principal_id_ok
\else
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid finality authority principal identifier'; END $configuration_error$;
\endif
\if :business_root_id_ok
\else
  DO $configuration_error$ BEGIN RAISE EXCEPTION 'invalid finality authority business-root identifier'; END $configuration_error$;
\endif

SET statement_timeout = '30s';
SET lock_timeout = '5s';
SET idle_in_transaction_session_timeout = '20s';
SET application_name = 'w2cpay/finality-authority-binding-provision';
SET search_path = pg_catalog;

BEGIN;
SELECT pg_catalog.set_config('w2cpay.provision.principal_id', :'principal_id', true);
SELECT pg_catalog.set_config('w2cpay.provision.business_root_id', :'business_root_id', true);

DO $binding_preflight$
DECLARE runtime_role name;
DECLARE object_row record;
DECLARE direct_superuser boolean;
BEGIN
  SELECT role_state.rolsuper INTO direct_superuser
  FROM pg_catalog.pg_roles AS role_state
  WHERE role_state.rolname=session_user AND current_user=session_user;
  IF direct_superuser IS DISTINCT FROM true THEN
    RAISE EXCEPTION USING ERRCODE='42501',
      MESSAGE='finality authority binding provisioning requires a direct superuser session';
  END IF;
  IF (SELECT count(*) FROM public.schema_migrations) <> 1
     OR NOT EXISTS (
       SELECT 1 FROM public.schema_migrations WHERE version=56 AND NOT dirty
     ) OR pg_catalog.to_regprocedure(
       'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v28_exact_paid_v1(text,text)'
     ) IS NOT NULL THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='finality authority binding provisioning requires clean pre-cutover Schema56';
  END IF;

  IF (SELECT count(*) FROM pg_catalog.pg_roles
      WHERE rolname IN (
        'w2cpay_fa_admission_login',
        'w2cpay_fa_fence_consumption_login',
        'w2cpay_fa_exact_paid_workflow_login'
      ) AND rolcanlogin AND NOT rolinherit AND NOT rolsuper AND NOT rolcreatedb
        AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls
        AND rolconnlimit=-1 AND rolvaliduntil='infinity'::timestamptz
        AND rolconfig IS NOT DISTINCT FROM ARRAY['search_path=pg_catalog']::text[]) <> 3
     OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS member_role ON member_role.oid=membership.member
    JOIN pg_catalog.pg_roles AS granted_role ON granted_role.oid=membership.roleid
    WHERE member_role.rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    ) OR granted_role.rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    )
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='finality authority runtime identities are not exactly provisioned';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings
    WHERE database_role <> 'w2cpay_fa_admission_login'
       OR principal_id::text <> pg_catalog.current_setting('w2cpay.provision.principal_id')
       OR runtime_mode <> 'ADMISSION' OR NOT active
  ) OR (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings) > 1
     OR EXISTS (
    SELECT 1
    FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
    WHERE database_role <> 'w2cpay_fa_fence_consumption_login'
       OR principal_id::text <> pg_catalog.current_setting('w2cpay.provision.principal_id')
       OR runtime_mode <> 'FENCE_CONSUMPTION' OR NOT active
  ) OR (SELECT count(*) FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings) > 1
     OR EXISTS (
    SELECT 1
    FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings
    WHERE database_role <> 'w2cpay_fa_exact_paid_workflow_login'
       OR business_root_id::text <> pg_catalog.current_setting('w2cpay.provision.business_root_id')
       OR runtime_mode <> 'WORKFLOW_AUTHORITY' OR NOT active
  ) OR (SELECT count(*) FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings) > 1 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='finality authority binding pre-state drifted';
  END IF;

  FOREACH runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_admission_login'::name,
    'w2cpay_fa_fence_consumption_login'::name,
    'w2cpay_fa_exact_paid_workflow_login'::name
  ] LOOP
    FOR object_row IN
      SELECT procedure_row.oid
      FROM pg_catalog.pg_proc AS procedure_row
      JOIN pg_catalog.pg_namespace AS namespace_row
        ON namespace_row.oid=procedure_row.pronamespace
      WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
    LOOP
      IF pg_catalog.has_function_privilege(runtime_role,object_row.oid,'EXECUTE') THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='finality authority binding provisioner refuses runtime EXECUTE pre-state';
      END IF;
    END LOOP;
  END LOOP;
END
$binding_preflight$;

SET LOCAL ROLE w2cpay_fa_admission_owner;
INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings(
  database_role,principal_id,runtime_mode,active
) VALUES('w2cpay_fa_admission_login',:'principal_id','ADMISSION',true)
ON CONFLICT (database_role) DO NOTHING;
RESET ROLE;

SET LOCAL ROLE w2cpay_fa_fence_owner;
INSERT INTO w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings(
  database_role,principal_id,runtime_mode,active
) VALUES('w2cpay_fa_fence_consumption_login',:'principal_id','FENCE_CONSUMPTION',true)
ON CONFLICT (database_role) DO NOTHING;
RESET ROLE;

SET LOCAL ROLE w2cpay_fa_workflow_owner;
INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings(
  database_role,business_root_id,runtime_mode,active
) VALUES('w2cpay_fa_exact_paid_workflow_login',:'business_root_id','WORKFLOW_AUTHORITY',true)
ON CONFLICT (database_role) DO NOTHING;
RESET ROLE;

DO $binding_postcondition$
BEGIN
  IF (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings) <> 1
     OR (SELECT count(*) FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings) <> 1
     OR (SELECT count(*) FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings) <> 1 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='finality authority binding postcondition failed';
  END IF;
END
$binding_postcondition$;

COMMIT;
\set principal_id ''
\set business_root_id ''
\set QUIET off
\echo 'Finality authority Schema56 bindings provisioned without runtime grants.'
