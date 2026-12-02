\set ON_ERROR_STOP on

DO $test$
DECLARE checkpoint_before jsonb; journal_before bigint; fence_before bigint; state text;
	base_package bytea; mutated_package bytea; projection jsonb; trust_field text; trust_value text;
BEGIN
  SELECT to_jsonb(value) INTO checkpoint_before
    FROM finality_protected_import_candidate.import_checkpoint AS value WHERE singleton;
  SELECT count(*) INTO journal_before FROM finality_protected_import_candidate.import_journal;
  SELECT generation INTO fence_before FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
  IF NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
       'wrong-database-target',jsonb_build_object('database_target_sha256',encode(digest('wrong-database','sha256'),'hex'))) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
       'wrong-importer-build',jsonb_build_object('importer_build_sha256',encode(digest('wrong-importer','sha256'),'hex'))) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
       'wrong-verifier-build',jsonb_build_object('verifier_build_sha256',encode(digest('wrong-verifier','sha256'),'hex'))) OR
     NOT finality_protected_import_candidate.contract_expect_checkpoint_rejection_v1(
       'wrong-policy',jsonb_build_object('verification_policy_version',2)) THEN
    RAISE EXCEPTION 'authority mismatch helper failed';
  END IF;
	base_package:=finality_protected_import_candidate.contract_package_v1('authority-trust-pin');
	projection:=jsonb_build_object(
		'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
		'import_id','import-authority-trust-pin',
		'import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(base_package),
		'package_sha256',finality_protected_import_candidate.contract_package_sha256_v1(base_package),
		'projection_sha256',repeat('0',64),
		'previous_checkpoint_sha256',(SELECT checkpoint_sha256 FROM finality_protected_import_candidate.import_checkpoint WHERE singleton),
		'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(base_package),
		'previous_epoch',(SELECT epoch FROM finality_protected_import_candidate.import_checkpoint WHERE singleton),
		'epoch',(SELECT epoch+1 FROM finality_protected_import_candidate.import_checkpoint WHERE singleton),
		'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
		finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
		finality_protected_import_candidate.contract_artifact_digests_v1('authority-trust-pin');
	FOREACH trust_field IN ARRAY ARRAY['anchor_trust_store_sha256','handoff_trust_store_sha256'] LOOP
		FOREACH trust_value IN ARRAY ARRAY[
			encode(digest('foreign-'||trust_field,'sha256'),'hex'),repeat('0',64)] LOOP
			mutated_package:=finality_protected_import_candidate.contract_package_mutation_v1(
				base_package,jsonb_build_object(trust_field,trust_value));
			BEGIN
				PERFORM finality_protected_import_candidate.import_external_receipt_v1(
					'import-authority-trust-pin',mutated_package,
					finality_protected_import_candidate.canonical_projection_v1(projection||jsonb_build_object(
						'package_sha256',finality_protected_import_candidate.contract_package_sha256_v1(mutated_package))));
				RAISE EXCEPTION 'untrusted trust pin accepted: %',trust_field;
			EXCEPTION WHEN check_violation THEN
				GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
				IF state IS DISTINCT FROM '23514' THEN RAISE; END IF;
			END;
		END LOOP;
	END LOOP;
  BEGIN
    UPDATE finality_protected_import_candidate.import_authority_config
       SET verifier_build_sha256=encode(digest('mutated-verifier','sha256'),'hex') WHERE singleton;
    RAISE EXCEPTION 'authority config mutation accepted';
  EXCEPTION WHEN check_violation THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>'23514' THEN RAISE; END IF;
  END;
  IF (SELECT to_jsonb(value) FROM finality_protected_import_candidate.import_checkpoint AS value WHERE singleton)<>checkpoint_before OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_journal)<>journal_before OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton)<>fence_before THEN
    RAISE EXCEPTION 'authority negative changed durable state';
  END IF;
END
$test$;

BEGIN ISOLATION LEVEL REPEATABLE READ;
DO $isolation$
DECLARE journal_before bigint; fence_before bigint; state text;
BEGIN
	SELECT count(*) INTO STRICT journal_before FROM finality_protected_import_candidate.import_journal;
	SELECT generation INTO STRICT fence_before FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
	BEGIN
		PERFORM finality_protected_import_candidate.import_external_receipt_v1(
			'isolation-negative',convert_to('{}','UTF8'),convert_to('{}','UTF8'));
		RAISE EXCEPTION 'non-READ-COMMITTED import accepted';
	EXCEPTION WHEN SQLSTATE '55000' THEN
		GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
		IF state IS DISTINCT FROM '55000' THEN RAISE; END IF;
	END;
	IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal) IS DISTINCT FROM journal_before OR
	   (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton) IS DISTINCT FROM fence_before THEN
		RAISE EXCEPTION 'isolation rejection changed durable state';
	END IF;
END
$isolation$;
COMMIT;

SELECT 'DATABASE_AUTHORITY_OK';
