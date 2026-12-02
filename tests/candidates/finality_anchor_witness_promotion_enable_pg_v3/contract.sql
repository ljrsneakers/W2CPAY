\set ON_ERROR_STOP on

DO $acl$
BEGIN
  IF has_function_privilege('w2cpay_witness_restore_v2_controller',
    'w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_runtime_v2(text,text,bigint,text)','EXECUTE') THEN
    RAISE EXCEPTION 'legacy restore controller still has direct enable authority';
  END IF;
  IF NOT has_function_privilege('w2cpay_fa_promotion_enable_v3_runtime',
    'w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(text,text,bigint,text,text,bigint,bigint,bytea)','EXECUTE') THEN
    RAISE EXCEPTION 'promotion enable runtime lacks fixed entry';
  END IF;
  IF has_table_privilege('w2cpay_fa_promotion_enable_v3_runtime',
    'w2cpay_finality_anchor_witness_restore_v2.restore_roots','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR
     has_table_privilege('w2cpay_fa_promotion_enable_v3_runtime',
    'w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') THEN
    RAISE EXCEPTION 'promotion enable runtime has direct table authority';
  END IF;
  IF has_function_privilege('w2cpay_fa_promotion_enable_v3_runtime',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._lock_generation_receipt_for_enable_v3(text)','EXECUTE') OR
     has_function_privilege('w2cpay_fa_promotion_enable_v3_runtime',
       'w2cpay_finality_anchor_exact_ledger_pg_v2._lock_promoted_authority_for_enable_v3(text,text,bigint,bigint)','EXECUTE') THEN
    RAISE EXCEPTION 'promotion enable runtime can bypass the fixed enable entry';
  END IF;
  IF has_function_privilege('w2cpay_fa_promotion_enable_v3_resolver',
       'w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(text,text,bigint,text,text,bigint,bigint,bytea)','EXECUTE') OR
     NOT has_function_privilege('w2cpay_fa_promotion_enable_v3_resolver',
       'w2cpay_finality_anchor_witness_restore_v2.resolve_reconciled_with_promotion_v3(text,text,bigint,text,text,bigint,bigint,bytea)','EXECUTE') THEN
    RAISE EXCEPTION 'enable resolver ACL drift';
  END IF;
END $acl$;

ALTER ROLE w2cpay_fa_promotion_enable_v3_runtime CREATEROLE;
SET SESSION AUTHORIZATION w2cpay_fa_promotion_enable_v3_runtime;
DO $runtime_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(
      'deployment.witness.primary','principal.candidate',12,repeat('0',64),repeat('1',64),2,4,convert_to('{}','UTF8'));
    RAISE EXCEPTION 'high-privilege promotion enable runtime was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END $runtime_drift$;
RESET SESSION AUTHORIZATION;
ALTER ROLE w2cpay_fa_promotion_enable_v3_runtime NOCREATEROLE;

ALTER ROLE w2cpay_witness_restore_v2_owner LOGIN;
SET SESSION AUTHORIZATION w2cpay_fa_promotion_enable_v3_resolver;
DO $owner_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.resolve_reconciled_with_promotion_v3(
      'deployment.witness.primary','principal.candidate',12,repeat('0',64),repeat('1',64),2,4,convert_to('{}','UTF8'));
    RAISE EXCEPTION 'login-capable promotion enable owner was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END $owner_drift$;
RESET SESSION AUTHORIZATION;
ALTER ROLE w2cpay_witness_restore_v2_owner NOLOGIN;

GRANT USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 TO w2cpay_fa_promotion_enable_v3_runtime;
SET SESSION AUTHORIZATION w2cpay_fa_promotion_enable_v3_runtime;
DO $runtime_schema_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(
      'deployment.witness.primary','principal.candidate',12,repeat('0',64),repeat('1',64),2,4,convert_to('{}','UTF8'));
    RAISE EXCEPTION 'cross-schema promotion enable runtime grant was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END $runtime_schema_drift$;
RESET SESSION AUTHORIZATION;
REVOKE USAGE ON SCHEMA w2cpay_finality_anchor_witness_intent_pg_v2 FROM w2cpay_fa_promotion_enable_v3_runtime;

GRANT EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_runtime_v2(text,text,bigint,text)
TO w2cpay_fa_promotion_enable_v3_resolver;
SET SESSION AUTHORIZATION w2cpay_fa_promotion_enable_v3_resolver;
DO $resolver_helper_drift$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.resolve_reconciled_with_promotion_v3(
      'deployment.witness.primary','principal.candidate',12,repeat('0',64),repeat('1',64),2,4,convert_to('{}','UTF8'));
    RAISE EXCEPTION 'extra helper grant to promotion enable resolver was accepted';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
END $resolver_helper_drift$;
RESET SESSION AUTHORIZATION;
REVOKE EXECUTE ON FUNCTION w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_runtime_v2(text,text,bigint,text)
FROM w2cpay_fa_promotion_enable_v3_resolver;

DO $dynamic_acl$
BEGIN
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_PROMOTION_ENABLE_PG_V3_DYNAMIC_ACL_OK|1';
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_PROMOTION_ENABLE_PG_V3_DYNAMIC_SCHEMA_ACL_OK|1';
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_PROMOTION_ENABLE_PG_V3_DYNAMIC_FUNCTION_ACL_OK|1';
END $dynamic_acl$;

UPDATE w2cpay_finality_anchor_witness_restore_v2.restore_runtime_bindings
SET deployment_root_id='deployment.witness.primary'
WHERE database_role='w2cpay_witness_restore_v2_controller';
UPDATE w2cpay_finality_anchor_witness_restore_v2.restore_workflow_bindings
SET deployment_root_id='deployment.witness.primary'
WHERE principal_id='principal.candidate' AND business_root_id='root.finality.primary';

SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
SELECT w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
  'deployment.witness.primary','principal.candidate',12,repeat('b',64),repeat('c',64));
RESET SESSION AUTHORIZATION;

SELECT principal_authorization_generation AS policy_generation,
       current_policy_revision AS policy_revision,
       current_witness_policy_sha256 AS policy_sha,
       endpoint_manifest_sha256 AS endpoint_sha
FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
WHERE principal_id='principal.candidate' \gset

SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
WITH manifest(raw) AS (
  SELECT convert_to(json_build_object(
    'schema','w2cpay.finality-anchor-witness-restore-reconciliation.v2',
    'deployment_root_id','deployment.witness.primary','external_incarnation',12,
    'backup_identity_sha256',repeat('b',64),'database_cluster_identity_sha256',repeat('c',64),
    'principal_id','principal.candidate','witness_authorization_generation',:'policy_generation'::bigint,
    'witness_policy_revision',:'policy_revision'::bigint,'witness_policy_sha256',:'policy_sha',
    'endpoint_manifest_sha256',:'endpoint_sha','server_ca_generation',7,
    'server_ca_bundle_sha256',repeat('f',64),'client_mapping_generation',8,
    'client_certificate_spki_sha256',repeat('1',64),'unresolved_intents_sha256',repeat('2',64),
    'dispatch_fences_sha256',repeat('3',64),'admission_high_water_sha256',repeat('4',64),
    'witness_results_high_water_sha256',repeat('5',64),
    'evidence_issued_at_unix_micros',floor(extract(epoch from clock_timestamp())*1000000)::bigint,
    'evidence_valid_through_unix_micros',floor(extract(epoch from clock_timestamp()+interval '5 minutes')*1000000)::bigint
  )::text,'UTF8')
)
SELECT w2cpay_finality_anchor_witness_restore_v2.record_reconciliation_v2(
  'deployment.witness.primary','principal.candidate',12,raw) AS restore_manifest_sha
FROM manifest \gset
RESET SESSION AUTHORIZATION;

SET SESSION AUTHORIZATION w2cpay_fa_promotion_v3_runtime;
WITH request_data AS (
  SELECT convert_to(json_build_object(
    'schema','w2cpay.finality-anchor-witness-generation-advance.v3',
    'deployment_root_id','deployment.witness.primary','principal_id','principal.candidate',
    'external_incarnation',12,'previous_cluster_epoch',1,'new_cluster_epoch',2,
    'previous_authorization_generation',3,'new_authorization_generation',4,
    'restore_manifest_sha256',:'restore_manifest_sha','nonce_sha256',repeat('d',64)
  )::text,'UTF8') raw
), digested AS (
  SELECT raw,encode(public.digest(convert_to('W2CPAY_WITNESS_GENERATION_ADVANCE_REQUEST_V3','UTF8')||raw,'sha256'),'hex') sha
  FROM request_data
), receipt AS (
  SELECT raw,sha,convert_to(json_build_object(
    'schema','w2cpay.finality-anchor-witness-generation-advance-receipt.v3',
    'witness_key_id','witness.key.1','advance_request_sha256',sha,
    'advance_request_base64','candidate','witness_applied_at_unix_micros',100,
    'evidence_valid_through_unix_micros',9999999999999999::bigint,
    'signature_base64','candidate')::text,'UTF8') receipt_raw
  FROM digested
), loaded AS (
  SELECT r.* FROM receipt r CROSS JOIN LATERAL
    w2cpay_finality_anchor_exact_ledger_pg_v2.load_generation_advance_authority_v3(
      'deployment.witness.primary','principal.candidate',12,1,2,3,4,:'restore_manifest_sha',r.raw)
)
SELECT sha AS advance_sha,encode(receipt_raw,'base64') AS receipt_b64,
  w2cpay_finality_anchor_exact_ledger_pg_v2.persist_generation_advance_receipt_v3(
    'deployment.witness.primary','principal.candidate',12,1,2,3,4,sha,raw,'witness.key.1',receipt_raw) AS promoted
FROM loaded \gset
RESET SESSION AUTHORIZATION;

\set ON_ERROR_STOP off
SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
SELECT w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_runtime_v2(
  'deployment.witness.primary','principal.candidate',12,:'restore_manifest_sha');
\if :ERROR
\else
  \echo 'legacy enable unexpectedly succeeded'
  \quit 1
\endif
RESET SESSION AUTHORIZATION;
\set ON_ERROR_STOP on

\set ON_ERROR_STOP off
SET SESSION AUTHORIZATION w2cpay_fa_promotion_enable_v3_runtime;
BEGIN READ WRITE;
SELECT w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(
  'deployment.witness.primary','principal.candidate',12,:'restore_manifest_sha',:'advance_sha',3,4,
  decode(:'receipt_b64','base64'));
\if :ERROR
\else
  \echo 'wrong promoted epoch unexpectedly enabled runtime'
  \quit 1
\endif
ROLLBACK;
RESET SESSION AUTHORIZATION;
\set ON_ERROR_STOP on
DO $still_reconciled$
BEGIN
  IF NOT EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots
    WHERE deployment_root_id='deployment.witness.primary' AND principal_id='principal.candidate' AND phase='RECONCILED') THEN
    RAISE EXCEPTION 'failed enable changed restore phase';
  END IF;
END $still_reconciled$;

SET SESSION AUTHORIZATION w2cpay_fa_promotion_enable_v3_resolver;
BEGIN READ ONLY;
SELECT w2cpay_finality_anchor_witness_restore_v2.resolve_reconciled_with_promotion_v3(
  'deployment.witness.primary','principal.candidate',12,:'restore_manifest_sha',:'advance_sha',2,4,
  decode(:'receipt_b64','base64'))='NOT_COMMITTED' AS resolved_not_committed \gset
ROLLBACK;
RESET SESSION AUTHORIZATION;
\if :resolved_not_committed
\else
  \echo 'resolver did not report NOT_COMMITTED'
  \quit 1
\endif

SET SESSION AUTHORIZATION w2cpay_fa_promotion_enable_v3_runtime;
BEGIN READ WRITE;
SELECT w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(
  'deployment.witness.primary','principal.candidate',12,:'restore_manifest_sha',:'advance_sha',2,4,
  decode(:'receipt_b64','base64')) AS enabled \gset
COMMIT;
RESET SESSION AUTHORIZATION;

\if :enabled
\else
  \echo 'promotion-bound enable returned false'
  \quit 1
\endif

DO $terminal$
BEGIN
  IF NOT EXISTS(
    SELECT 1 FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots
    WHERE deployment_root_id='deployment.witness.primary' AND principal_id='principal.candidate'
      AND external_incarnation=12 AND phase='ENABLED') OR
    NOT EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
    NOT EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
    NOT EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id='root.finality.primary' AND active) THEN
    RAISE EXCEPTION 'promotion-bound enable terminal state mismatch';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_PROMOTION_ENABLE_PG_V3_E2E_OK|1';
END $terminal$;

SET SESSION AUTHORIZATION w2cpay_fa_promotion_enable_v3_resolver;
BEGIN READ ONLY;
SELECT w2cpay_finality_anchor_witness_restore_v2.resolve_reconciled_with_promotion_v3(
  'deployment.witness.primary','principal.candidate',12,:'restore_manifest_sha',:'advance_sha',2,4,
  decode(:'receipt_b64','base64'))='EXACT_ENABLED' AS resolved_exact_enabled \gset
ROLLBACK;
RESET SESSION AUTHORIZATION;
\if :resolved_exact_enabled
\else
  \echo 'resolver did not report EXACT_ENABLED'
  \quit 1
\endif

\set ON_ERROR_STOP off
SET SESSION AUTHORIZATION w2cpay_fa_promotion_enable_v3_runtime;
BEGIN READ WRITE;
SELECT w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(
  'deployment.witness.primary','principal.candidate',12,:'restore_manifest_sha',:'advance_sha',2,4,
  decode(:'receipt_b64','base64'));
\if :ERROR
\else
  \echo 'terminal enable unexpectedly replayed'
  \quit 1
\endif
ROLLBACK;
RESET SESSION AUTHORIZATION;
\set ON_ERROR_STOP on
