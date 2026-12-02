\set ON_ERROR_STOP on

DO $test$
DECLARE
  receipt_id uuid;
  package_value bytea:=finality_protected_import_candidate.contract_package_v1('activation-revocation');
  package_sha text;
  projection bytea;
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  fence_before bigint;
  isolated_before bigint;
  invalidations_before bigint;
  targets jsonb;
  result finality_protected_import_candidate.import_result_v1;
BEGIN
  SELECT id INTO STRICT receipt_id FROM finality_activation_fence_candidate.external_receipts LIMIT 1;
  SELECT * INTO checkpoint_before FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT generation INTO fence_before FROM finality_activation_fence_candidate.trust_fence WHERE singleton;
  SELECT generation INTO isolated_before FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
  SELECT count(*) INTO invalidations_before FROM finality_activation_fence_candidate.trust_invalidations;
  SELECT jsonb_agg(target ORDER BY target->>'kind',target->>'value') INTO targets
    FROM (
      SELECT value AS target FROM jsonb_array_elements(checkpoint_before.revoked_targets)
      UNION ALL
      SELECT jsonb_build_object('kind','VERIFIER_BUILD','value',encode(verifier_build_sha256,'hex'))
        FROM finality_activation_fence_candidate.external_receipts WHERE id=receipt_id
    ) AS combined;
  package_sha:=finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  projection:=finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-activation-revocation',
    'import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,
    'projection_sha256',encode(digest('activation-revocation-projection','sha256'),'hex'),
    'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',checkpoint_before.epoch,'epoch',checkpoint_before.epoch+1,
    'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
    finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
    jsonb_build_object(
      'revocation_sequence',checkpoint_before.revocation_sequence+1,
      'current_revocation_sha256',encode(digest('activation-revocation','sha256'),'hex'),
      'revoked_targets_json',targets::text) ||
    finality_protected_import_candidate.contract_artifact_digests_v1('activation-revocation'));
  SELECT * INTO result FROM finality_protected_import_candidate.import_external_receipt_v1(
    'import-activation-revocation',package_value,projection);
  IF NOT result.result_authorized OR
     (SELECT generation FROM finality_activation_fence_candidate.trust_fence WHERE singleton)<>fence_before+2 OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton)<>isolated_before OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)<>checkpoint_before.generation+1 OR
     (SELECT count(*) FROM finality_activation_fence_candidate.trust_invalidations)<>invalidations_before+1 OR
     NOT EXISTS (
       SELECT 1 FROM finality_activation_fence_candidate.trust_invalidations
        WHERE cause_kind='EXTERNAL_RECEIPT' AND cause_id=receipt_id
          AND examined_count=1 AND held_count=1 AND generation_before=fence_before AND generation_after=fence_before+1) OR
     NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.settlement_effects WHERE state='HELD') OR
     NOT EXISTS (
       SELECT 1 FROM finality_protected_import_candidate.activation_fence_advances
        WHERE import_id='import-activation-revocation'
          AND generation_before=fence_before+1 AND generation_after=fence_before+2) THEN
    RAISE EXCEPTION 'import revocation containment mismatch';
  END IF;
END
$test$;

DO $test$
DECLARE
  receipt_case text:='post-revoked-receipt';
  receipt_build bytea:=finality_activation_fence_candidate.test_digest_v1(
    'post-revoked-receipt:verifier-build');
  receipt_id uuid:=finality_activation_fence_candidate.contract_uuid_v1(
    'post-revoked-receipt:receipt');
  package_value bytea:=finality_protected_import_candidate.contract_package_v1(
    'activation-post-revoked');
  package_sha text;
  projection bytea;
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  targets jsonb;
  result finality_protected_import_candidate.import_result_v1;
  receipt_count_before bigint;
  state text;
BEGIN
  SELECT * INTO STRICT checkpoint_before
    FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT count(*) INTO receipt_count_before
    FROM finality_activation_fence_candidate.external_receipts;
  SELECT jsonb_agg(target ORDER BY target->>'kind' COLLATE "C",target->>'value' COLLATE "C")
    INTO STRICT targets
    FROM (
      SELECT value AS target FROM jsonb_array_elements(checkpoint_before.revoked_targets)
      UNION ALL
      SELECT jsonb_build_object('kind','VERIFIER_BUILD','value',encode(receipt_build,'hex'))
    ) AS combined;
  package_sha:=finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  projection:=finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-activation-post-revoked',
    'import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,
    'projection_sha256',encode(digest('activation-post-revoked-projection','sha256'),'hex'),
    'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',checkpoint_before.epoch,'epoch',checkpoint_before.epoch+1,
    'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
    finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
    jsonb_build_object(
      'revocation_sequence',checkpoint_before.revocation_sequence+1,
      'current_revocation_sha256',encode(digest('activation-post-revoked','sha256'),'hex'),
      'revoked_targets_json',targets::text) ||
    finality_protected_import_candidate.contract_artifact_digests_v1('activation-post-revoked'));
  SELECT * INTO STRICT result
    FROM finality_protected_import_candidate.import_external_receipt_v1(
      'import-activation-post-revoked',package_value,projection);
  IF result.result_authorized IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'unused verifier build revocation did not commit';
  END IF;

  BEGIN
    PERFORM finality_activation_fence_candidate.contract_seed_fixture_v1(receipt_case);
    RAISE EXCEPTION 'receipt using an already revoked verifier build was inserted';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'23514' THEN RAISE; END IF;
  END;
  IF (SELECT count(*) FROM finality_activation_fence_candidate.external_receipts)
       IS DISTINCT FROM receipt_count_before OR
     EXISTS (SELECT 1 FROM finality_activation_fence_candidate.external_receipts
       WHERE id=receipt_id) THEN
    RAISE EXCEPTION 'post-revocation receipt rejection changed durable state';
  END IF;
END
$test$;

DO $test$
DECLARE
  checkpoint finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  fence_before bigint;
  invalidations_before bigint;
  journal_before bigint;
  targets jsonb;
BEGIN
  SELECT * INTO checkpoint FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT generation INTO fence_before FROM finality_activation_fence_candidate.trust_fence WHERE singleton;
  SELECT count(*) INTO invalidations_before FROM finality_activation_fence_candidate.trust_invalidations;
  SELECT count(*) INTO journal_before FROM finality_protected_import_candidate.import_journal;
  SELECT jsonb_agg(target ORDER BY target->>'kind',target->>'value') INTO targets
    FROM (
      SELECT value AS target FROM jsonb_array_elements(checkpoint.revoked_targets)
      UNION ALL
      SELECT jsonb_build_object('kind','ROOT','value',encode(digest('unmapped-root','sha256'),'hex'))
    ) AS combined;
  IF NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'unmapped-root-containment',jsonb_build_object(
      'revocation_sequence',checkpoint.revocation_sequence+1,
      'current_revocation_sha256',encode(digest('unmapped-root-revocation','sha256'),'hex'),
      'revoked_targets_json',targets::text)) OR
     (SELECT generation FROM finality_activation_fence_candidate.trust_fence WHERE singleton)<>fence_before OR
     (SELECT count(*) FROM finality_activation_fence_candidate.trust_invalidations)<>invalidations_before OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_journal)<>journal_before THEN
    RAISE EXCEPTION 'unmapped revocation did not fail closed';
  END IF;
END
$test$;

SELECT 'ACTIVATION_REVOCATION_INTEGRATION_OK';
