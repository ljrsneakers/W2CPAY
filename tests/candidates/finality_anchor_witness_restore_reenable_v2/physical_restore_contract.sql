\set ON_ERROR_STOP on

DO $inherited$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots WHERE deployment_root_id='deployment.witness.primary' AND principal_id='principal.candidate' AND external_incarnation=12 AND phase='ENABLED') OR
     NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id='root.finality.primary' AND active) THEN
    RAISE EXCEPTION 'physical restore did not inherit enabled snapshot';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_PHYSICAL_RESTORE_INHERITED_ACTIVE_OK|1';
END $inherited$;

SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
DO $stale_incarnation$
BEGIN
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
      'deployment.witness.primary','principal.candidate',12,repeat('d',64),repeat('e',64));
    RAISE EXCEPTION 'restored runtime accepted stale incarnation';
  EXCEPTION WHEN SQLSTATE 'P2201' THEN NULL;
  END;
END $stale_incarnation$;
RESET SESSION AUTHORIZATION;

DO $stale_atomic$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots WHERE deployment_root_id='deployment.witness.primary' AND principal_id='principal.candidate' AND external_incarnation=12 AND phase='ENABLED') OR
     NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id='root.finality.primary' AND active) THEN
    RAISE EXCEPTION 'stale incarnation caused partial disable';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_PHYSICAL_RESTORE_STALE_INCARNATION_ATOMIC_OK|1';
END $stale_atomic$;

SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
BEGIN READ WRITE;
SELECT w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
  'deployment.witness.primary','principal.candidate',13,repeat('d',64),repeat('e',64));
ROLLBACK;
RESET SESSION AUTHORIZATION;

DO $rollback_atomic$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots WHERE deployment_root_id='deployment.witness.primary' AND principal_id='principal.candidate' AND external_incarnation=12 AND phase='ENABLED') OR
     NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id='root.finality.primary' AND active) THEN
    RAISE EXCEPTION 'rolled-back disable left partial restored state';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_PHYSICAL_RESTORE_DISABLE_ROLLBACK_ATOMIC_OK|1';
END $rollback_atomic$;

SET SESSION AUTHORIZATION w2cpay_witness_restore_v2_controller;
SELECT w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2('deployment.witness.primary','principal.candidate',13,repeat('d',64),repeat('e',64));
RESET SESSION AUTHORIZATION;

DO $disabled$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_restore_v2.restore_roots WHERE deployment_root_id='deployment.witness.primary' AND principal_id='principal.candidate' AND external_incarnation=13 AND phase='DISABLED') OR
     EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings WHERE principal_id='principal.candidate' AND active) OR
     EXISTS (SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings WHERE business_root_id='root.finality.primary' AND active) THEN
    RAISE EXCEPTION 'physical restore was not disabled before network';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_PHYSICAL_RESTORE_DISABLED_BEFORE_NETWORK_OK|1';
END $disabled$;
