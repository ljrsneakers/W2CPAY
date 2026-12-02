\set ON_ERROR_STOP on

DO $terminal$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots WHERE deployment_root_id='deployment.witness.primary' AND principal_id='principal.candidate' AND external_incarnation=13 AND phase='DISABLED') THEN
    RAISE EXCEPTION 'networked restored runtime is not exact disabled incarnation';
  END IF;
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_dispatch_pg_v2._set_restore_binding_active_v2('principal.candidate',true);
    RAISE EXCEPTION 'raw dispatch reactivation bypassed disabled restore';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2._set_restore_binding_active_v2('principal.candidate',true);
    RAISE EXCEPTION 'fenced dispatch reactivation bypassed disabled restore';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_workflow_authority_pg_v2._set_restore_binding_active_v2('root.finality.primary',true);
    RAISE EXCEPTION 'workflow reactivation bypassed disabled restore';
  EXCEPTION WHEN SQLSTATE '42501' THEN NULL;
  END;
  IF EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id='root.finality.primary' AND active) THEN
    RAISE EXCEPTION 'networked disabled restore changed runtime state';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_PHYSICAL_RESTORE_NETWORK_BYPASS_REJECTED_OK|1';
END $terminal$;

SELECT advance_request_sha256 AS old_advance_sha,
       encode(receipt_raw,'base64') AS old_receipt_b64,
       new_cluster_epoch AS old_epoch,
       new_authorization_generation AS old_generation,
       convert_from(advance_request_raw,'UTF8')::jsonb->>'restore_manifest_sha256' AS old_manifest_sha
FROM w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3
WHERE deployment_root_id='deployment.witness.primary' AND principal_id='principal.candidate' AND external_incarnation=12 \gset

\set ON_ERROR_STOP off
SET SESSION AUTHORIZATION w2cpay_fa_promotion_enable_v3_runtime;
SELECT w2cpay_finality_anchor_witness_restore_v2.enable_reconciled_with_promotion_v3(
  'deployment.witness.primary','principal.candidate',12,:'old_manifest_sha',:'old_advance_sha',
  :'old_epoch'::bigint,:'old_generation'::bigint,decode(:'old_receipt_b64','base64'));
\if :ERROR
\else
  \echo 'historical promotion receipt re-enabled restored runtime'
  \quit 1
\endif
RESET SESSION AUTHORIZATION;
\set ON_ERROR_STOP on

SET SESSION AUTHORIZATION w2cpay_fa_promotion_enable_v3_resolver;
BEGIN READ ONLY;
SELECT w2cpay_finality_anchor_witness_restore_v2.resolve_reconciled_with_promotion_v3(
  'deployment.witness.primary','principal.candidate',12,:'old_manifest_sha',:'old_advance_sha',
  :'old_epoch'::bigint,:'old_generation'::bigint,decode(:'old_receipt_b64','base64'))='CONFLICT'
  AS old_resolver_conflict \gset
ROLLBACK;
RESET SESSION AUTHORIZATION;
\if :old_resolver_conflict
\else
  \echo 'historical promotion resolver did not return CONFLICT'
  \quit 1
\endif

DO $historical_terminal$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots WHERE deployment_root_id='deployment.witness.primary' AND principal_id='principal.candidate' AND external_incarnation=13 AND phase='DISABLED') OR
     EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id='root.finality.primary' AND active) THEN
    RAISE EXCEPTION 'historical promotion attempt changed disabled restore';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_PHYSICAL_RESTORE_HISTORICAL_PROMOTION_REJECTED_OK|1';
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_PHYSICAL_RESTORE_HISTORICAL_RESOLVER_CONFLICT_OK|1';
END $historical_terminal$;
