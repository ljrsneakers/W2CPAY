[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$sourceRoot = Join-Path $root 'internal\finalityauthoritysql'
$migrationRoot = Join-Path $root 'migrations'

function Write-Utf8NoBom {
  param([string]$Path, [string]$Value)
  [System.IO.File]::WriteAllText(
    $Path,
    $Value.Replace("`r`n", "`n").Replace("`r", "`n"),
    [System.Text.UTF8Encoding]::new($false)
  )
}

$schema56Sources = @(
  'schema56_authority_identity_foundation_v1.sql',
  'schema56_pgcrypto_owner_dependencies_v1.sql',
  'schema56_intent_core_types_v1.sql',
  'schema56_intent_authority_relations_v1.sql',
  'schema56_intent_owner_entries_v1.sql',
  'schema56_dispatch_authority_relations_v1.sql',
  'schema56_dispatch_owner_entries_v1.sql',
  'schema56_fence_authority_relations_v1.sql',
  'schema56_admission_authority_relations_v1.sql',
  'schema56_admission_owner_entries_v1.sql',
  'schema56_fence_owner_entries_v1.sql',
  'schema56_exact_ledger_v2.sql',
  'schema56_admission_runtime_v2.sql',
  'schema56_fence_consumption_runtime_v2.sql',
  'schema56_workflow_authority_relations_v1.sql',
  'schema56_workflow_owner_entries_v1.sql'
)

$schema56Preamble = @'
BEGIN;

-- Schema56 installs the authority foundation only. These purpose-specific
-- identities are deliberately NOLOGIN and receive no runtime capability here.
RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '30s';
SET LOCAL statement_timeout = '5min';

DO $schema56_preflight$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
    WHERE rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login',
      'w2cpay_fa_exact_pg_v2_owner'
    )
  ) OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_namespace
    WHERE nspname IN (
      'w2cpay_finality_anchor_witness_intent_pg_v2',
      'w2cpay_finality_anchor_witness_dispatch_pg_v2',
      'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2',
      'w2cpay_finality_anchor_witness_admission_pg_v2',
      'w2cpay_finality_anchor_witness_workflow_authority_pg_v2',
      'w2cpay_finality_anchor_exact_ledger_pg_v2'
    )
  ) THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'Schema56 authority identity or namespace already exists';
  END IF;
  IF pg_catalog.to_regprocedure(
       'payments.assert_v28_invoice_funding_v1()'
     ) IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'Schema56 requires the Schema55 V28 repair base';
  END IF;
END
$schema56_preflight$;

CREATE ROLE w2cpay_fa_admission_login
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_fence_consumption_login
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
CREATE ROLE w2cpay_fa_exact_paid_workflow_login
  NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
  NOREPLICATION NOBYPASSRLS CONNECTION LIMIT -1 PASSWORD NULL;
ALTER ROLE w2cpay_fa_admission_login SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_fence_consumption_login SET search_path = pg_catalog;
ALTER ROLE w2cpay_fa_exact_paid_workflow_login SET search_path = pg_catalog;

'@

$schema56Postamble = @'

RESET ROLE;
SET LOCAL search_path = pg_catalog;
DO $schema56_postcondition$
DECLARE runtime_role name;
DECLARE object_row record;
DECLARE privilege_name text;
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles AS role_row
    WHERE role_row.rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    )
      AND (
        role_row.rolcanlogin OR role_row.rolinherit OR role_row.rolsuper
        OR role_row.rolcreatedb OR role_row.rolcreaterole
        OR role_row.rolreplication OR role_row.rolbypassrls
      )
  ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_auth_members AS membership
    JOIN pg_catalog.pg_roles AS member_role
      ON member_role.oid = membership.member
    JOIN pg_catalog.pg_roles AS granted_role
      ON granted_role.oid = membership.roleid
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
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'Schema56 runtime identity is active or has membership';
  END IF;

  IF (SELECT pg_catalog.count(*)
      FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings) <> 0
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings) <> 0
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings) <> 0
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_exact_ledger_pg_v2.runtime_bindings) <> 0 THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'Schema56 installed a runtime binding';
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
        ON namespace_row.oid = procedure_row.pronamespace
      WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
    LOOP
      IF pg_catalog.has_function_privilege(
           runtime_role, object_row.oid, 'EXECUTE'
         ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000',
          MESSAGE = 'Schema56 installed runtime EXECUTE';
      END IF;
    END LOOP;
    FOR object_row IN
      SELECT relation_row.oid
      FROM pg_catalog.pg_class AS relation_row
      JOIN pg_catalog.pg_namespace AS namespace_row
        ON namespace_row.oid = relation_row.relnamespace
      WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
        AND relation_row.relkind IN ('r','p','v','m','S','f')
    LOOP
      FOREACH privilege_name IN ARRAY ARRAY[
        'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
      ] LOOP
        IF pg_catalog.has_table_privilege(
             runtime_role, object_row.oid, privilege_name
           ) THEN
          RAISE EXCEPTION USING ERRCODE = '55000',
            MESSAGE = 'Schema56 installed a runtime relation privilege';
        END IF;
      END LOOP;
    END LOOP;
  END LOOP;
END
$schema56_postcondition$;

COMMIT;
'@

$parts = [System.Collections.Generic.List[string]]::new()
$parts.Add($schema56Preamble)
foreach ($name in $schema56Sources) {
  $path = Join-Path $sourceRoot $name
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw "Schema56 source missing: $name"
  }
  $parts.Add("`n-- BEGIN SOURCE $name`n")
  $parts.Add([System.IO.File]::ReadAllText($path))
  $parts.Add("`n-- END SOURCE $name`n")
}
$parts.Add($schema56Postamble)
Write-Utf8NoBom `
  -Path (Join-Path $migrationRoot '000056_finality_authority_foundation.up.sql') `
  -Value ([string]::Concat($parts))

$schema56Down = @'
DO $irreversible$
BEGIN
  RAISE EXCEPTION USING
    ERRCODE = '55000',
    MESSAGE = 'migration 56 is intentionally irreversible: authority facts and runtime bindings must be retired through the reviewed operational protocol';
END
$irreversible$;
'@
Write-Utf8NoBom `
  -Path (Join-Path $migrationRoot '000056_finality_authority_foundation.down.sql') `
  -Value $schema56Down

$schema57Sources = @(
  'schema57_v28_exact_paid_owner_grants_v1.sql',
  'schema57_v28_exact_paid_codec_v1.sql',
  'schema57_v28_exact_paid_authority_locator_v1.sql',
  'schema57_v28_exact_paid_money_head_v1.sql',
  'schema57_v28_exact_paid_provider_topology_v1.sql',
  'schema57_v28_exact_paid_provenance_v1.sql',
  'schema57_v28_exact_paid_observation_activation_v1.sql',
  'schema57_v28_exact_paid_commerce_v1.sql',
  'schema57_v28_exact_paid_intent_reservation_v1.sql',
  'schema57_v28_exact_paid_effect_sets_v1.sql',
  'schema57_v28_exact_paid_v3_legacy_projection_v1.sql',
  'schema57_v28_exact_paid_post_lock_decision_v1.sql',
  'schema57_v28_exact_paid_owner_identity_v1.sql',
  'schema57_v28_exact_paid_allocation_projection_v1.sql',
  'schema57_v28_exact_paid_transaction_ack_v1.sql',
  'schema57_v28_exact_paid_invoice_projection_v1.sql',
  'schema57_v28_exact_paid_history_projection_v1.sql',
  'schema57_v28_exact_paid_outbox_projection_v1.sql',
  'schema57_v28_exact_paid_hold_projection_v1.sql',
  'schema57_v28_exact_paid_allocation_assertion_v1.sql',
  'schema57_v28_exact_paid_money_apply_v1.sql',
  'schema57_v28_exact_paid_receipt_v1.sql',
  'schema57_v28_exact_paid_facade_v1.sql',
  'schema57_v28_exact_paid_delivery_v1.sql',
  'schema57_v28_exact_paid_runtime_health_v1.sql',
  'schema57_v28_exact_paid_runtime_cutover_v1.sql'
)

$schema57Preamble = @'
BEGIN;

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '30s';
SET LOCAL statement_timeout = '5min';

-- Bindings and LOGIN attributes are provisioned after Schema56 by the
-- external activation owner. Schema57 refuses an unprovisioned or merged pool.
DO $schema57_preflight$
DECLARE admission_principal text;
DECLARE fence_principal text;
DECLARE runtime_role name;
DECLARE object_row record;
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles AS role_row
    WHERE role_row.rolname IN (
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    ) AND (
      NOT role_row.rolcanlogin OR role_row.rolinherit OR role_row.rolsuper
      OR role_row.rolcreatedb OR role_row.rolcreaterole
      OR role_row.rolreplication OR role_row.rolbypassrls
    )
  ) OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_roles
        WHERE rolname IN (
          'w2cpay_fa_admission_login',
          'w2cpay_fa_fence_consumption_login',
          'w2cpay_fa_exact_paid_workflow_login'
        )) <> 3 OR EXISTS (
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
      MESSAGE='Schema57 runtime role identity is not exactly provisioned';
  END IF;
  IF pg_catalog.has_database_privilege(
       'public',pg_catalog.current_database(),'CONNECT'
     ) OR EXISTS (
    SELECT 1
    FROM pg_catalog.unnest(ARRAY[
      'w2cpay_fa_admission_login',
      'w2cpay_fa_fence_consumption_login',
      'w2cpay_fa_exact_paid_workflow_login'
    ]) AS managed(role_name)
    WHERE pg_catalog.has_database_privilege(
      managed.role_name,pg_catalog.current_database(),'CONNECT,CREATE,TEMPORARY'
    )
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 runtime database reachability was granted before cutover';
  END IF;

  SELECT principal_id::text INTO STRICT admission_principal
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings
  WHERE database_role='w2cpay_fa_admission_login'
    AND runtime_mode='ADMISSION' AND active;
  SELECT principal_id::text INTO STRICT fence_principal
  FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings
  WHERE database_role='w2cpay_fa_fence_consumption_login'
    AND runtime_mode='FENCE_CONSUMPTION' AND active;
  IF admission_principal IS DISTINCT FROM fence_principal
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings) <> 1
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings) <> 1
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings
         WHERE database_role='w2cpay_fa_exact_paid_workflow_login'
           AND runtime_mode='WORKFLOW_AUTHORITY' AND active) <> 1
     OR (SELECT pg_catalog.count(*)
         FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings) <> 1 THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 runtime bindings are absent, merged, or inconsistent';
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
          MESSAGE='Schema57 refuses a pre-existing runtime EXECUTE';
      END IF;
    END LOOP;
  END LOOP;

  IF NOT pg_catalog.has_function_privilege(
       'w2cpay_matcher',
       'payments.process_finalized_tron_exact_matches_v1(integer)',
       'EXECUTE'
     ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger
    WHERE tgrelid='payments.invoices'::regclass
      AND tgname='trg_invoice_create_fulfillment_hold'
      AND tgenabled='O' AND NOT tgisinternal
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 legacy writer pre-state drifted';
  END IF;
EXCEPTION
  WHEN NO_DATA_FOUND OR TOO_MANY_ROWS THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 runtime binding cardinality drifted';
END
$schema57_preflight$;

'@

$schema57Postamble = @'

RESET ROLE;
SET LOCAL search_path = pg_catalog;
SET CONSTRAINTS ALL IMMEDIATE;
DO $schema57_postcondition$
DECLARE runtime_role name;
DECLARE object_row record;
DECLARE privilege_name text;
DECLARE allowed regprocedure[];
BEGIN
  IF pg_catalog.has_function_privilege(
       'w2cpay_matcher',
       'payments.process_finalized_tron_exact_matches_v1(integer)',
       'EXECUTE'
     ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger
    WHERE tgrelid='payments.invoices'::regclass
      AND tgname='trg_invoice_create_fulfillment_hold'
      AND tgenabled='D' AND NOT tgisinternal
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger
    WHERE tgrelid='payments.payment_allocations'::regclass
      AND tgname='ct_assert_v28_payment_allocation'
      AND tgenabled='O' AND tgdeferrable AND tginitdeferred
      AND tgfoid='w2cpay_finality_anchor_witness_workflow_authority_pg_v2._assert_v28_exact_paid_allocation_v1()'::regprocedure::oid
  ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 legacy cutover post-state drifted';
  END IF;

  FOREACH runtime_role IN ARRAY ARRAY[
    'w2cpay_fa_admission_login'::name,
    'w2cpay_fa_fence_consumption_login'::name,
    'w2cpay_fa_exact_paid_workflow_login'::name
  ] LOOP
    IF NOT pg_catalog.has_database_privilege(
         runtime_role,pg_catalog.current_database(),'CONNECT'
       ) OR pg_catalog.has_database_privilege(
         runtime_role,pg_catalog.current_database(),'CREATE,TEMPORARY'
       ) THEN
      RAISE EXCEPTION USING ERRCODE='55000',
        MESSAGE='Schema57 runtime database ACL post-state drifted';
    END IF;
    allowed := CASE runtime_role
      WHEN 'w2cpay_fa_admission_login'::name THEN ARRAY[
        'w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(text,text,text,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(text,text,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(text,text,text,text,text,text,text,text,text,text,bigint,bytea,text,bytea,text,bytea,text,timestamp with time zone,timestamp with time zone)'::regprocedure,
        'w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(text,text,text,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(text,text,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(text,text,text,text,text,text,text,text,text,text,bigint,text)'::regprocedure
        ,'w2cpay_finality_anchor_witness_admission_pg_v2.claim_v28_exact_paid_delivery_v1(text,text,uuid,integer)'::regprocedure
        ,'w2cpay_finality_anchor_witness_admission_pg_v2.renew_v28_exact_paid_delivery_v1(text,text,text,uuid,bigint,integer)'::regprocedure
        ,'w2cpay_finality_anchor_witness_admission_pg_v2.finish_v28_exact_paid_delivery_v1(text,text,text,uuid,bigint,text,integer)'::regprocedure
        ,'w2cpay_finality_anchor_witness_admission_pg_v2.runtime_health_v1(text)'::regprocedure
      ]
      WHEN 'w2cpay_fa_fence_consumption_login'::name THEN ARRAY[
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)'::regprocedure,
        'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text)'::regprocedure
        ,'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.runtime_health_v1(text)'::regprocedure
      ]
      ELSE ARRAY[
        'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v28_exact_paid_v1(text,text)'::regprocedure
        ,'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_health_v1(text)'::regprocedure
      ]
    END;
    FOR object_row IN
      SELECT procedure_row.oid
      FROM pg_catalog.pg_proc AS procedure_row
      JOIN pg_catalog.pg_namespace AS namespace_row
        ON namespace_row.oid=procedure_row.pronamespace
      WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
    LOOP
      IF pg_catalog.has_function_privilege(runtime_role,object_row.oid,'EXECUTE')
           IS DISTINCT FROM (object_row.oid=ANY(allowed::oid[])) THEN
        RAISE EXCEPTION USING ERRCODE='55000',
          MESSAGE='Schema57 runtime function ACL post-state drifted';
      END IF;
    END LOOP;
    FOR object_row IN
      SELECT relation_row.oid
      FROM pg_catalog.pg_class AS relation_row
      JOIN pg_catalog.pg_namespace AS namespace_row
        ON namespace_row.oid=relation_row.relnamespace
      WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
        AND relation_row.relkind IN ('r','p','v','m','S','f')
    LOOP
      FOREACH privilege_name IN ARRAY ARRAY[
        'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
      ] LOOP
        IF pg_catalog.has_table_privilege(runtime_role,object_row.oid,privilege_name) THEN
          RAISE EXCEPTION USING ERRCODE='55000',
            MESSAGE='Schema57 runtime relation ACL post-state drifted';
        END IF;
      END LOOP;
    END LOOP;
  END LOOP;
  IF pg_catalog.has_database_privilege(
       'public',pg_catalog.current_database(),'CONNECT'
     ) THEN
    RAISE EXCEPTION USING ERRCODE='55000',
      MESSAGE='Schema57 PUBLIC CONNECT post-state drifted';
  END IF;
END
$schema57_postcondition$;

COMMIT;
'@

$parts = [System.Collections.Generic.List[string]]::new()
$parts.Add($schema57Preamble)
foreach ($name in $schema57Sources) {
  $path = Join-Path $sourceRoot $name
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw "Schema57 source missing: $name"
  }
  $parts.Add("`n-- BEGIN SOURCE $name`n")
  $parts.Add([System.IO.File]::ReadAllText($path))
  $parts.Add("`n-- END SOURCE $name`n")
}
$parts.Add($schema57Postamble)
Write-Utf8NoBom `
  -Path (Join-Path $migrationRoot '000057_v28_exact_paid_runtime_cutover.up.sql') `
  -Value ([string]::Concat($parts))

$schema57Down = @'
DO $irreversible$
BEGIN
  RAISE EXCEPTION USING
    ERRCODE = '55000',
    MESSAGE = 'migration 57 is intentionally irreversible: re-enabling a legacy money writer after exact-paid receipts exist requires the reviewed retirement protocol';
END
$irreversible$;
'@
Write-Utf8NoBom `
  -Path (Join-Path $migrationRoot '000057_v28_exact_paid_runtime_cutover.down.sql') `
  -Value $schema57Down

Write-Output 'GENERATED_FINALITY_AUTHORITY_MIGRATIONS=56,57'
