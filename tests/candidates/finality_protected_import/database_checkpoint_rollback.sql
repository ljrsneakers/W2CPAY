\set ON_ERROR_STOP on

DO $test$
DECLARE
  package_value bytea := finality_protected_import_candidate.contract_package_v1('checkpoint-advance');
  package_sha text;
  projection jsonb;
  projection_raw bytea;
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  result finality_protected_import_candidate.import_result_v1;
BEGIN
  SELECT * INTO checkpoint_before FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  package_sha:=finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  projection:=jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-checkpoint-advance','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,'projection_sha256',encode(digest('checkpoint-advance-projection','sha256'),'hex'),
    'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',checkpoint_before.epoch,'epoch',checkpoint_before.epoch+1,
    'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
    finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
    jsonb_build_object(
      'rotation_sequence',checkpoint_before.rotation_sequence+1,
      'current_rotation_sha256',encode(digest('rotation-advance','sha256'),'hex')) ||
    finality_protected_import_candidate.contract_artifact_digests_v1('checkpoint-advance');
  projection_raw:=finality_protected_import_candidate.canonical_projection_v1(projection);
  SELECT * INTO result FROM finality_protected_import_candidate.import_external_receipt_v1(
    'import-checkpoint-advance',package_value,projection_raw);
  IF NOT result.result_authorized OR
     (SELECT rotation_sequence FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)<>checkpoint_before.rotation_sequence+1 OR
     (SELECT revocation_sequence FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)<>checkpoint_before.revocation_sequence OR
     (SELECT revoked_targets FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) IS DISTINCT FROM
       checkpoint_before.revoked_targets THEN
    RAISE EXCEPTION 'monotonic checkpoint advance failed';
  END IF;
END
$test$;

CREATE FUNCTION finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
  p_case text,
  p_mutation jsonb
) RETURNS boolean LANGUAGE plpgsql AS $helper$
DECLARE
  package_value bytea := finality_protected_import_candidate.contract_package_v1('checkpoint-negative');
  package_sha text;
  projection jsonb;
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  journal_before bigint;
  artifact_before bigint;
  receipt_before bigint;
  fence_before bigint;
  state text;
BEGIN
  SELECT * INTO checkpoint_before FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT count(*) INTO journal_before FROM finality_protected_import_candidate.import_journal;
  SELECT count(*) INTO artifact_before FROM finality_protected_import_candidate.import_artifacts;
  SELECT count(*) INTO receipt_before FROM finality_protected_import_candidate.external_receipt_projection;
  SELECT generation INTO fence_before FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
  package_sha:=finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  projection:=jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-checkpoint-negative','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,'projection_sha256',encode(digest('checkpoint-negative-projection','sha256'),'hex'),
    'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',checkpoint_before.epoch,'epoch',checkpoint_before.epoch+1,
    'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
    finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
    finality_protected_import_candidate.contract_artifact_digests_v1('checkpoint-negative') || p_mutation;
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      'import-checkpoint-negative',package_value,
      finality_protected_import_candidate.canonical_projection_v1(projection));
    RAISE EXCEPTION 'checkpoint negative accepted: %',p_case;
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'23514' THEN RAISE; END IF;
  END;
  IF (SELECT checkpoint_sha256 FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)<>checkpoint_before.checkpoint_sha256 OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)<>checkpoint_before.generation OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_journal)<>journal_before OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts)<>artifact_before OR
     (SELECT count(*) FROM finality_protected_import_candidate.external_receipt_projection)<>receipt_before OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton)<>fence_before THEN
    RAISE EXCEPTION 'checkpoint rejection changed durable state: %',p_case;
  END IF;
  RETURN true;
END
$helper$;

CREATE FUNCTION finality_protected_import_candidate.contract_expect_bound_package_rejection_v1(
  p_case text,
  p_package_mutation jsonb,
  p_projection_mutation jsonb
) RETURNS boolean LANGUAGE plpgsql AS $helper$
DECLARE
  package_value bytea := finality_protected_import_candidate.contract_package_v1(p_case);
  package_sha text;
  projection jsonb;
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  journal_before bigint;
  result_before bigint;
  artifact_before bigint;
  receipt_before bigint;
  fence_before bigint;
  state text;
BEGIN
  package_value:=finality_protected_import_candidate.contract_package_mutation_v1(
    package_value,p_package_mutation);
  package_sha:=finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  SELECT * INTO STRICT checkpoint_before
    FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT count(*) INTO journal_before FROM finality_protected_import_candidate.import_journal;
  SELECT count(*) INTO result_before FROM finality_protected_import_candidate.import_results;
  SELECT count(*) INTO artifact_before FROM finality_protected_import_candidate.import_artifacts;
  SELECT count(*) INTO receipt_before FROM finality_protected_import_candidate.external_receipt_projection;
  SELECT generation INTO STRICT fence_before
    FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
  projection:=jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-'||p_case,
    'import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,
    'projection_sha256',encode(digest(p_case||'-projection','sha256'),'hex'),
    'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',checkpoint_before.epoch,'epoch',checkpoint_before.epoch+1,
    'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
    finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
    finality_protected_import_candidate.contract_artifact_digests_v1(p_case) ||
    p_projection_mutation;
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1(
      'import-'||p_case,package_value,
      finality_protected_import_candidate.canonical_projection_v1(projection));
    RAISE EXCEPTION 'bound package negative accepted: %',p_case;
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'23514' THEN RAISE; END IF;
  END;
  IF (SELECT checkpoint_sha256 FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)
       IS DISTINCT FROM checkpoint_before.checkpoint_sha256 OR
     (SELECT floor_state_v5_sha256 FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)
       IS DISTINCT FROM checkpoint_before.floor_state_v5_sha256 OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)
       IS DISTINCT FROM checkpoint_before.generation OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_journal) IS DISTINCT FROM journal_before OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_results) IS DISTINCT FROM result_before OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts) IS DISTINCT FROM artifact_before OR
     (SELECT count(*) FROM finality_protected_import_candidate.external_receipt_projection) IS DISTINCT FROM receipt_before OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton)
       IS DISTINCT FROM fence_before THEN
    RAISE EXCEPTION 'bound package rejection changed durable state: %',p_case;
  END IF;
  RETURN true;
END
$helper$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA finality_protected_import_candidate FROM PUBLIC;

DO $test$
DECLARE
  raw_value bytea;
  encoded_value text;
  digest_value text;
BEGIN
  raw_value:=convert_to('detached-previous-floor-state','UTF8');
  encoded_value:=translate(replace(rtrim(encode(raw_value,'base64'),'='),E'\n',''),'+/','-_');
  digest_value:=encode(digest(raw_value,'sha256'),'hex');
  IF NOT finality_protected_import_candidate.contract_expect_bound_package_rejection_v1(
    'previous-floor-state-split',
    jsonb_build_object('previous_floor_state_v5',encoded_value,
      'previous_floor_state_v5_sha256',digest_value),
    jsonb_build_object('previous_floor_state_v5_sha256',digest_value)) THEN
    RAISE EXCEPTION 'previous floor state split helper failed';
  END IF;

  raw_value:=convert_to('anchor-checkpoint-genesis','UTF8');
  encoded_value:=translate(replace(rtrim(encode(raw_value,'base64'),'='),E'\n',''),'+/','-_');
  digest_value:=encode(digest(raw_value,'sha256'),'hex');
  IF NOT finality_protected_import_candidate.contract_expect_bound_package_rejection_v1(
    'historical-checkpoint-reuse',
    jsonb_build_object('anchor_checkpoint',encoded_value,'anchor_checkpoint_sha256',digest_value),
    jsonb_build_object('checkpoint_sha256',digest_value,'anchor_checkpoint_sha256',digest_value)) THEN
    RAISE EXCEPTION 'historical checkpoint reuse helper failed';
  END IF;

  raw_value:=convert_to('floor_state_v5-genesis','UTF8');
  encoded_value:=translate(replace(rtrim(encode(raw_value,'base64'),'='),E'\n',''),'+/','-_');
  digest_value:=encode(digest(raw_value,'sha256'),'hex');
  IF NOT finality_protected_import_candidate.contract_expect_bound_package_rejection_v1(
    'historical-floor-state-reuse',
    jsonb_build_object('floor_state_v5',encoded_value,'floor_state_v5_sha256',digest_value),
    jsonb_build_object('floor_state_v5_sha256',digest_value)) THEN
    RAISE EXCEPTION 'historical floor state reuse helper failed';
  END IF;
END
$test$;

DO $test$
DECLARE
  checkpoint finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  self_revoked_verifier_targets text;
	self_revoked_importer_targets text;
  self_revoked_bundle_targets text;
BEGIN
  SELECT * INTO checkpoint FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT jsonb_agg(item ORDER BY item->>'kind' COLLATE "C",item->>'value' COLLATE "C")::text
    INTO self_revoked_verifier_targets
    FROM jsonb_array_elements(checkpoint.revoked_targets||jsonb_build_array(jsonb_build_object(
      'kind','VERIFIER_BUILD','value',(SELECT verifier_build_sha256
        FROM finality_protected_import_candidate.import_authority_config WHERE singleton)))) AS target(item);
  SELECT jsonb_agg(item ORDER BY item->>'kind' COLLATE "C",item->>'value' COLLATE "C")::text
	INTO self_revoked_importer_targets
	FROM jsonb_array_elements(checkpoint.revoked_targets||jsonb_build_array(jsonb_build_object(
		'kind','VERIFIER_BUILD','value',(SELECT importer_build_sha256
			FROM finality_protected_import_candidate.import_authority_config WHERE singleton)))) AS target(item);
  SELECT jsonb_agg(item ORDER BY item->>'kind' COLLATE "C",item->>'value' COLLATE "C")::text
    INTO self_revoked_bundle_targets
    FROM jsonb_array_elements(checkpoint.revoked_targets||jsonb_build_array(jsonb_build_object(
      'kind','TRUST_BUNDLE','value',encode(digest(
        'bundle-'||(checkpoint.minimum_bundle_sequence+1)::text,'sha256'),'hex')))) AS target(item);
  IF NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'witness-set-change',jsonb_build_object('witness_set_id','witness-set-foreign')) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'anchor-checkpoint-identity-split',jsonb_build_object(
      'checkpoint_sha256',encode(digest('detached-next-checkpoint','sha256'),'hex'))) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'bundle-floor-regression',jsonb_build_object('minimum_bundle_sequence',checkpoint.minimum_bundle_sequence-1,
      'current_bundle_sha256',encode(digest('bundle-regressed','sha256'),'hex'))) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'rotation-regression',jsonb_build_object('rotation_sequence',checkpoint.rotation_sequence-1,
      'current_rotation_sha256',repeat('0',64))) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'revocation-regression',jsonb_build_object('revocation_sequence',checkpoint.revocation_sequence-1,
      'current_revocation_sha256',repeat('0',64))) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'same-sequence-fork',jsonb_build_object('current_revocation_sha256',encode(digest('forked-revocation','sha256'),'hex'))) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'same-sequence-invented-revocation',jsonb_build_object('revoked_targets_json',
      (jsonb_build_array(jsonb_build_object(
        'kind','VERIFIER_BUILD','value',encode(digest('invented-revocation','sha256'),'hex'))) ||
       checkpoint.revoked_targets)::text)) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'noncanonical-revocation-order',jsonb_build_object(
      'revocation_sequence',checkpoint.revocation_sequence+1,
      'current_revocation_sha256',encode(digest('reordered-revocation','sha256'),'hex'),
      'revoked_targets_json',(checkpoint.revoked_targets || jsonb_build_array(jsonb_build_object(
        'kind','VERIFIER_BUILD','value',encode(digest('invented-revocation','sha256'),'hex'))))::text)) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'duplicate-revocation-target',jsonb_build_object(
      'revocation_sequence',checkpoint.revocation_sequence+1,
      'current_revocation_sha256',encode(digest('duplicate-revocation','sha256'),'hex'),
      'revoked_targets_json',(checkpoint.revoked_targets || checkpoint.revoked_targets)::text)) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'self-revoked-verifier-build',jsonb_build_object(
      'revocation_sequence',checkpoint.revocation_sequence+1,
      'current_revocation_sha256',encode(digest('self-revoked-verifier','sha256'),'hex'),
      'revoked_targets_json',self_revoked_verifier_targets)) OR
	 NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
	'self-revoked-importer-build',jsonb_build_object(
		'revocation_sequence',checkpoint.revocation_sequence+1,
		'current_revocation_sha256',encode(digest('self-revoked-importer','sha256'),'hex'),
		'revoked_targets_json',self_revoked_importer_targets)) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'self-revoked-current-bundle',jsonb_build_object(
      'revocation_sequence',checkpoint.revocation_sequence+1,
      'current_revocation_sha256',encode(digest('self-revoked-bundle','sha256'),'hex'),
      'revoked_targets_json',self_revoked_bundle_targets)) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
    'cumulative-revocation-omission',jsonb_build_object('revoked_targets_json','[]')) THEN
    RAISE EXCEPTION 'checkpoint rejection helper failed';
  END IF;
END
$test$;

SELECT 'DATABASE_CHECKPOINT_ROLLBACK_OK';
