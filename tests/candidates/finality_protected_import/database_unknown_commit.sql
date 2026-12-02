\set ON_ERROR_STOP on

CREATE EXTENSION dblink;

DO $test$
DECLARE
  package_value bytea := finality_protected_import_candidate.contract_package_v1('unknown-commit');
  package_sha text;
  projection bytea;
  query_text text;
  sent integer;
  completed boolean := false;
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  fence_before bigint;
  journal_before bigint;
  expected finality_protected_import_candidate.import_results%ROWTYPE;
  recovered finality_protected_import_candidate.import_result_v1;
BEGIN
  SELECT * INTO STRICT checkpoint_before
    FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT generation INTO STRICT fence_before
    FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
  SELECT count(*) INTO STRICT journal_before
    FROM finality_protected_import_candidate.import_journal;

  package_sha:=finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  projection:=finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-unknown-commit',
    'import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,
    'projection_sha256',encode(digest('unknown-commit-projection','sha256'),'hex'),
    'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',checkpoint_before.epoch,'epoch',checkpoint_before.epoch+1,
    'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
    finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
    finality_protected_import_candidate.contract_artifact_digests_v1('unknown-commit'));

  PERFORM dblink_connect('unknown_commit_client','dbname='||current_database());
  query_text:=format(
    'SELECT * FROM finality_protected_import_candidate.import_external_receipt_v1(%L,decode(%L,''hex''),decode(%L,''hex''))',
    'import-unknown-commit',encode(package_value,'hex'),encode(projection,'hex'));
  SELECT dblink_send_query('unknown_commit_client',query_text) INTO sent;
  IF sent IS DISTINCT FROM 1 THEN RAISE EXCEPTION 'unknown-commit query was not sent'; END IF;

  FOR attempt IN 1..5000 LOOP
    SELECT dblink_is_busy('unknown_commit_client')=0 INTO STRICT completed;
    EXIT WHEN completed IS TRUE;
    PERFORM pg_sleep(0.001);
  END LOOP;
  IF completed IS DISTINCT FROM true THEN RAISE EXCEPTION 'unknown-commit server result did not complete'; END IF;
  IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal) IS DISTINCT FROM journal_before+1 OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) IS DISTINCT FROM checkpoint_before.generation+1 OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton) IS DISTINCT FROM fence_before+1 THEN
    RAISE EXCEPTION 'server completion was not durably visible before client loss';
  END IF;

  -- Deliberately discard the completed response instead of calling
  -- dblink_get_result: the client knows only that its connection was lost.
  PERFORM dblink_disconnect('unknown_commit_client');

  SELECT * INTO STRICT expected
    FROM finality_protected_import_candidate.import_results
   WHERE import_id='import-unknown-commit';
  PERFORM dblink_connect('unknown_commit_recovery','dbname='||current_database());
  SELECT r.* INTO STRICT recovered
    FROM dblink('unknown_commit_recovery',format(
      'SELECT * FROM finality_protected_import_candidate.read_import_result_v1(%L,%L)',
      'import-unknown-commit',package_sha)) AS r(
        disposition text,result_authorized boolean,package_sha256 text,
        previous_checkpoint_sha256 text,checkpoint_sha256 text,committed_at timestamptz,
        result_sha256 text,external_receipt_id uuid);

  IF recovered.result_authorized IS DISTINCT FROM false OR
     recovered.disposition IS DISTINCT FROM expected.disposition OR
     recovered.package_sha256 IS DISTINCT FROM expected.package_sha256 OR
     recovered.previous_checkpoint_sha256 IS DISTINCT FROM expected.previous_checkpoint_sha256 OR
     recovered.checkpoint_sha256 IS DISTINCT FROM expected.checkpoint_sha256 OR
     recovered.committed_at IS DISTINCT FROM expected.committed_at OR
     recovered.result_sha256 IS DISTINCT FROM expected.result_sha256 OR
     recovered.external_receipt_id IS DISTINCT FROM expected.external_receipt_id OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_journal) IS DISTINCT FROM journal_before+1 OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts) IS DISTINCT FROM (journal_before+1)*18 OR
     (SELECT count(*) FROM finality_protected_import_candidate.external_receipt_projection) IS DISTINCT FROM journal_before+1 THEN
    RAISE EXCEPTION 'unknown-commit recovery mismatch: authorized=% disposition=%/% package=% previous=% checkpoint=% committed=% result=% external=% counts=%/%/% expected=%',
      recovered.result_authorized,recovered.disposition,expected.disposition,
      recovered.package_sha256 IS NOT DISTINCT FROM expected.package_sha256,
      recovered.previous_checkpoint_sha256 IS NOT DISTINCT FROM expected.previous_checkpoint_sha256,
      recovered.checkpoint_sha256 IS NOT DISTINCT FROM expected.checkpoint_sha256,
      recovered.committed_at IS NOT DISTINCT FROM expected.committed_at,
      recovered.result_sha256 IS NOT DISTINCT FROM expected.result_sha256,
      recovered.external_receipt_id IS NOT DISTINCT FROM expected.external_receipt_id,
      (SELECT count(*) FROM finality_protected_import_candidate.import_journal),
      (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts),
      (SELECT count(*) FROM finality_protected_import_candidate.external_receipt_projection),
      journal_before+1;
  END IF;
  PERFORM dblink_disconnect('unknown_commit_recovery');
END
$test$;

DROP EXTENSION dblink;
SELECT 'DATABASE_UNKNOWN_COMMIT_OK';
