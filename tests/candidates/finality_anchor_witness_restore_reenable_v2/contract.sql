\set ON_ERROR_STOP on

DO $contract$
DECLARE bad integer;
BEGIN
  IF to_regclass('w2cpay_finality_anchor_witness_restore_v2.restore_roots') IS NULL OR
     to_regclass('w2cpay_finality_anchor_witness_restore_v2.restore_runtime_bindings') IS NULL OR
     to_regclass('w2cpay_finality_anchor_witness_restore_v2.restore_workflow_bindings') IS NULL THEN
    RAISE EXCEPTION 'restore state tables missing';
  END IF;
  IF (SELECT rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_owner') THEN
    RAISE EXCEPTION 'restore owner role drift';
  END IF;
  IF NOT (SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_controller') THEN
    RAISE EXCEPTION 'restore controller role drift';
  END IF;
  SELECT count(*) INTO bad FROM information_schema.role_table_grants WHERE grantee='w2cpay_witness_restore_v2_controller';
  IF bad<>0 THEN RAISE EXCEPTION 'restore controller has table privilege'; END IF;
  IF has_database_privilege('w2cpay_witness_restore_v2_controller',current_database(),'TEMP') THEN RAISE EXCEPTION 'restore controller has TEMP'; END IF;
  IF NOT has_function_privilege('w2cpay_witness_restore_v2_controller','w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(text,text,bigint,text,text)','EXECUTE') OR
     NOT has_function_privilege('w2cpay_witness_restore_v2_controller','w2cpay_finality_anchor_witness_restore_v2.record_reconciliation_v2(text,text,bigint,bytea)','EXECUTE') OR
     NOT has_function_privilege('w2cpay_witness_restore_v2_controller','w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_runtime_v2(text,text,bigint,text)','EXECUTE') OR
     NOT has_function_privilege('w2cpay_witness_restore_v2_controller','w2cpay_finality_anchor_witness_restore_v2.resolve_disabled_runtime_v2(text,text,bigint,text,text)','EXECUTE') OR
     has_function_privilege('w2cpay_witness_restore_v2_controller','w2cpay_finality_anchor_witness_restore_v2.assert_enabled_incarnation_v2(text,text,bigint,text)','EXECUTE') THEN
    RAISE EXCEPTION 'restore controller function ACL drift';
  END IF;
  IF has_function_privilege('public','w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_runtime_v2(text,text,bigint,text)','EXECUTE') THEN RAISE EXCEPTION 'PUBLIC restore enable'; END IF;
  IF has_function_privilege('public','w2cpay_finality_anchor_witness_dispatch_pg_v2._restore_activation_guard_v2()','EXECUTE') OR
     has_function_privilege('public','w2cpay_finality_anchor_witness_workflow_authority_pg_v2._restore_activation_guard_v2()','EXECUTE') OR
     has_function_privilege('public','w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._restore_activation_guard_v2()','EXECUTE') THEN
    RAISE EXCEPTION 'PUBLIC restore activation guard';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_SQL_CONTRACT_OK|1';
END
$contract$;

SELECT current_witness_policy_sha256 AS restore_policy_sha,
       endpoint_manifest_sha256 AS restore_manifest_sha
FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
WHERE principal_id='principal.candidate' \gset

ALTER ROLE w2cpay_witness_restore_v2_controller CREATEROLE;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
DO $runtime_acl_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
      'deployment.candidate','principal.candidate',2,repeat('b',64),repeat('c',64));
    RAISE EXCEPTION 'high-privilege restore controller was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$runtime_acl_drift$;
RESET SESSION AUTHORIZATION;
ALTER ROLE w2cpay_witness_restore_v2_controller NOCREATEROLE;

ALTER ROLE w2cpay_witness_restore_v2_owner LOGIN;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
DO $owner_acl_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
      'deployment.candidate','principal.candidate',2,repeat('b',64),repeat('c',64));
    RAISE EXCEPTION 'login-capable restore owner was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$owner_acl_drift$;
RESET SESSION AUTHORIZATION;
ALTER ROLE w2cpay_witness_restore_v2_owner NOLOGIN;

DO $membership_role$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='w2cpay_witness_restore_v2_acl_drift') THEN
    CREATE ROLE w2cpay_witness_restore_v2_acl_drift NOLOGIN;
  END IF;
END
$membership_role$;
GRANT w2cpay_witness_restore_v2_acl_drift TO w2cpay_witness_restore_v2_controller;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
DO $controller_membership_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
      'deployment.candidate','principal.candidate',2,repeat('b',64),repeat('c',64));
    RAISE EXCEPTION 'restore controller role membership was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$controller_membership_drift$;
RESET SESSION AUTHORIZATION;
REVOKE w2cpay_witness_restore_v2_acl_drift FROM w2cpay_witness_restore_v2_controller;

GRANT w2cpay_witness_restore_v2_owner TO w2cpay_witness_restore_v2_acl_drift;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
DO $owner_membership_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
      'deployment.candidate','principal.candidate',2,repeat('b',64),repeat('c',64));
    RAISE EXCEPTION 'restore owner role membership was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$owner_membership_drift$;
RESET SESSION AUTHORIZATION;
REVOKE w2cpay_witness_restore_v2_owner FROM w2cpay_witness_restore_v2_acl_drift;

GRANT SELECT ON w2cpay_finality_anchor_witness_restore_v2.restore_roots
  TO w2cpay_witness_restore_v2_controller;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
DO $table_acl_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
      'deployment.candidate','principal.candidate',2,repeat('b',64),repeat('c',64));
    RAISE EXCEPTION 'restore controller with direct table access was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$table_acl_drift$;
RESET SESSION AUTHORIZATION;
REVOKE SELECT ON w2cpay_finality_anchor_witness_restore_v2.restore_roots
  FROM w2cpay_witness_restore_v2_controller;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  TO w2cpay_witness_restore_v2_controller;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
DO $schema_acl_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
      'deployment.candidate','principal.candidate',2,repeat('b',64),repeat('c',64));
    RAISE EXCEPTION 'restore controller with unrelated schema access was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$schema_acl_drift$;
RESET SESSION AUTHORIZATION;
REVOKE USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2
  FROM w2cpay_witness_restore_v2_controller;

GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_restore_v2.assert_enabled_current_v2(text)
  TO w2cpay_witness_restore_v2_controller;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
DO $function_acl_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
      'deployment.candidate','principal.candidate',2,repeat('b',64),repeat('c',64));
    RAISE EXCEPTION 'restore controller with extra function access was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$function_acl_drift$;
RESET SESSION AUTHORIZATION;
REVOKE EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_restore_v2.assert_enabled_current_v2(text)
  FROM w2cpay_witness_restore_v2_controller;

DO $acl_drift_closed$
BEGIN
  IF EXISTS (
    SELECT 1 FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots
    WHERE deployment_root_id='deployment.candidate' AND principal_id='principal.candidate'
  ) THEN
    RAISE EXCEPTION 'ACL drift attempt changed restore state';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DYNAMIC_ACL_OK|1';
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DYNAMIC_OBJECT_ACL_OK|1';
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DYNAMIC_SCHEMA_ACL_OK|1';
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DYNAMIC_MEMBERSHIP_ACL_OK|1';
END
$acl_drift_closed$;

SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
SELECT w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
  'deployment.candidate','principal.candidate',2,repeat('b',64),repeat('c',64));
RESET SESSION AUTHORIZATION;
DO $disabled$
BEGIN
  IF EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id='root.finality.primary' AND active) THEN
    RAISE EXCEPTION 'disable did not close runtime bindings';
  END IF;
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_dispatch_pg_v2._set_restore_binding_active_v2('principal.candidate',true);
    RAISE EXCEPTION 'disabled raw runtime was reactivated';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._set_restore_binding_active_v2('principal.candidate',true);
    RAISE EXCEPTION 'disabled fenced runtime was reactivated';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._set_restore_binding_active_v2('root.finality.primary',true);
    RAISE EXCEPTION 'disabled workflow runtime was reactivated';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END
$disabled$;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
BEGIN READ ONLY;
SELECT w2cpay_finality_anchor_witness_restore_v2.resolve_disabled_runtime_v2('deployment.candidate','principal.candidate',2,repeat('b',64),repeat('c',64))='EXACT_DISABLED' AS exact_disabled \gset
SELECT w2cpay_finality_anchor_witness_restore_v2.resolve_disabled_runtime_v2('deployment.candidate','principal.candidate',3,repeat('b',64),repeat('c',64))='CONFLICT' AS wrong_incarnation_conflict \gset
ROLLBACK;
RESET SESSION AUTHORIZATION;
\if :exact_disabled
\else
  \echo 'disable resolver did not return EXACT_DISABLED'
  \quit 1
\endif
\if :wrong_incarnation_conflict
\else
  \echo 'disable resolver did not reject wrong incarnation'
  \quit 1
\endif
DO $disable_resolver$ BEGIN RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DISABLE_RESOLVER_OK|1'; END $disable_resolver$;
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
WITH manifest(raw) AS (
  SELECT convert_to(json_build_object(
    'schema','w2cpay.finality-anchor-witness-restore-reconciliation.v2',
    'deployment_root_id','deployment.candidate','external_incarnation',2,
    'backup_identity_sha256',repeat('b',64),'database_cluster_identity_sha256',repeat('c',64),
    'principal_id','principal.candidate','witness_authorization_generation',5,
    'witness_policy_revision',19,'witness_policy_sha256',:'restore_policy_sha',
    'endpoint_manifest_sha256',:'restore_manifest_sha','server_ca_generation',7,
    'server_ca_bundle_sha256',repeat('f',64),'client_mapping_generation',8,
    'client_certificate_spki_sha256',repeat('1',64),'unresolved_intents_sha256',repeat('2',64),
    'dispatch_fences_sha256',repeat('3',64),'admission_high_water_sha256',repeat('4',64),
    'witness_results_high_water_sha256',repeat('5',64),
    'evidence_issued_at_unix_micros',floor(extract(epoch from clock_timestamp())*1000000)::bigint,
    'evidence_valid_through_unix_micros',floor(extract(epoch from clock_timestamp()+interval '5 minutes')*1000000)::bigint
  )::text,'UTF8')
), reconciled AS (
  SELECT w2cpay_finality_anchor_witness_restore_v2.record_reconciliation_v2(
    'deployment.candidate','principal.candidate',2,raw) digest FROM manifest
)
SELECT w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_runtime_v2(
  'deployment.candidate','principal.candidate',2,digest) FROM reconciled;
RESET SESSION AUTHORIZATION;

DO $enabled$
BEGIN
  IF NOT EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots WHERE deployment_root_id='deployment.candidate' AND principal_id='principal.candidate' AND external_incarnation=2 AND phase='ENABLED') OR
     NOT EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     NOT EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     NOT EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id='root.finality.primary' AND active) THEN
    RAISE EXCEPTION 'exact reconciled incarnation did not enable bindings';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_STATE_MACHINE_OK|1';
END
$enabled$;

UPDATE w2cpay_finality_anchor_witness_restore_v2.restore_roots
SET evidence_valid_through_unix_micros=1
WHERE deployment_root_id='deployment.candidate' AND principal_id='principal.candidate';
SET ROLE w2cpay_fa_witness_dispatch_pg_v2_owner;
DO $raw_expired$
BEGIN
  IF EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id='principal.candidate' AND active) THEN
    RAISE EXCEPTION 'expired restore evidence remained visible to raw dispatch owner';
  END IF;
END
$raw_expired$;
RESET ROLE;
SET ROLE w2cpay_fa_witness_dispatch_fence_pg_v2_owner;
DO $fence_expired$
BEGIN
  IF EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id='principal.candidate' AND active) THEN
    RAISE EXCEPTION 'expired restore evidence remained visible to fence dispatch owner';
  END IF;
END
$fence_expired$;
RESET ROLE;
SET ROLE w2cpay_fa_witness_workflow_authority_pg_v2_owner;
DO $workflow_expired$
BEGIN
  IF EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id='root.finality.primary' AND active) THEN
    RAISE EXCEPTION 'expired restore evidence remained visible to workflow authority owner';
  END IF;
END
$workflow_expired$;
RESET ROLE;
SET ROLE w2cpay_fa_witness_intent_pg_v2_owner;
DO $policy_expired$
BEGIN
  IF EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots WHERE principal_id='principal.candidate') THEN
    RAISE EXCEPTION 'expired restore evidence remained visible to policy authority owner';
  END IF;
END
$policy_expired$;
RESET ROLE;
UPDATE w2cpay_finality_anchor_witness_restore_v2.restore_roots
SET evidence_valid_through_unix_micros=floor(extract(epoch FROM clock_timestamp()+interval '5 minutes')*1000000)::bigint
WHERE deployment_root_id='deployment.candidate' AND principal_id='principal.candidate';

SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
DO $replay$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2('deployment.candidate','principal.candidate',2,repeat('b',64),repeat('c',64));
    RAISE EXCEPTION 'same incarnation was reused';
  EXCEPTION WHEN SQLSTATE 'P2201' THEN NULL;
  END;
END
$replay$;
RESET SESSION AUTHORIZATION;
