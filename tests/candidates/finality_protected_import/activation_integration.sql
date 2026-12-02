\set ON_ERROR_STOP on

DO $test$
DECLARE
  package_value bytea := finality_protected_import_candidate.contract_package_v1('activation');
  package_sha text;
  projection bytea;
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  fence_before bigint;
  isolated_before bigint;
  result finality_protected_import_candidate.import_result_v1;
  state text;
BEGIN
  SELECT * INTO checkpoint_before FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT generation INTO fence_before FROM finality_activation_fence_candidate.trust_fence WHERE singleton;
  SELECT generation INTO isolated_before FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
  BEGIN
    UPDATE finality_activation_fence_candidate.trust_fence SET generation=generation+1,updated_at=clock_timestamp() WHERE singleton;
    RAISE EXCEPTION 'direct activation fence update accepted';
  EXCEPTION WHEN insufficient_privilege THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'42501' THEN RAISE; END IF;
  END;
  package_sha:=finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  projection:=finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-activation','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,'projection_sha256',repeat('e',64),
    'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',checkpoint_before.epoch,'epoch',checkpoint_before.epoch+1,
    'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
    finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
    finality_protected_import_candidate.contract_artifact_digests_v1('activation'));
  SELECT * INTO result FROM finality_protected_import_candidate.import_external_receipt_v1('import-activation',package_value,projection);
  IF NOT result.result_authorized OR
     (SELECT generation FROM finality_activation_fence_candidate.trust_fence WHERE singleton)<>fence_before+1 OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton)<>isolated_before OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)<>checkpoint_before.generation+1 OR
     (SELECT count(*) FROM finality_protected_import_candidate.activation_fence_advances WHERE import_id='import-activation')<>1 THEN
    RAISE EXCEPTION 'activation fence integration mismatch';
  END IF;
END
$test$;

SELECT 'ACTIVATION_INTEGRATION_OK';
