\set ON_ERROR_STOP on

CREATE FUNCTION finality_protected_import_candidate.contract_expect_restore_failure_v1(
  p_case text,p_witness text,p_epoch bigint,p_digest text,p_state text
) RETURNS boolean LANGUAGE plpgsql AS $helper$
DECLARE state text; checkpoint_before jsonb; journal_before bigint; fence_before bigint;
BEGIN
  SELECT to_jsonb(value) INTO checkpoint_before
    FROM finality_protected_import_candidate.import_checkpoint AS value WHERE singleton;
  SELECT count(*) INTO journal_before FROM finality_protected_import_candidate.import_journal;
  SELECT generation INTO fence_before FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
  BEGIN
    PERFORM finality_protected_import_candidate.restore_anchor_preflight_v1(p_witness,p_epoch,p_digest);
    RAISE EXCEPTION 'restore mismatch accepted: %',p_case;
  EXCEPTION WHEN others THEN
    GET STACKED DIAGNOSTICS state=RETURNED_SQLSTATE;
    IF state<>p_state THEN RAISE EXCEPTION 'restore case % returned %, expected %',p_case,state,p_state; END IF;
  END;
  IF (SELECT to_jsonb(value) FROM finality_protected_import_candidate.import_checkpoint AS value WHERE singleton)<>checkpoint_before OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_journal)<>journal_before OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton)<>fence_before THEN
    RAISE EXCEPTION 'restore preflight mutated state: %',p_case;
  END IF;
  RETURN true;
END
$helper$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA finality_protected_import_candidate FROM PUBLIC;

DO $test$
DECLARE checkpoint finality_protected_import_candidate.import_checkpoint%ROWTYPE;
BEGIN
  SELECT * INTO checkpoint FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  IF finality_protected_import_candidate.restore_anchor_preflight_v1(
       checkpoint.witness_set_id,checkpoint.epoch,checkpoint.checkpoint_sha256)<>'MATCH' OR
     NOT finality_protected_import_candidate.contract_expect_restore_failure_v1(
       'database-behind',checkpoint.witness_set_id,checkpoint.epoch+1,encode(digest('anchor-ahead','sha256'),'hex'),'55000') OR
     NOT finality_protected_import_candidate.contract_expect_restore_failure_v1(
       'anchor-behind',checkpoint.witness_set_id,checkpoint.epoch-1,encode(digest('anchor-behind','sha256'),'hex'),'55000') OR
     NOT finality_protected_import_candidate.contract_expect_restore_failure_v1(
       'same-epoch-fork',checkpoint.witness_set_id,checkpoint.epoch,encode(digest('anchor-fork','sha256'),'hex'),'23514') OR
     NOT finality_protected_import_candidate.contract_expect_restore_failure_v1(
       'witness-set-mismatch','witness-set-foreign',checkpoint.epoch,checkpoint.checkpoint_sha256,'23514') OR
     NOT finality_protected_import_candidate.contract_expect_restore_failure_v1(
       'null-epoch',checkpoint.witness_set_id,NULL,checkpoint.checkpoint_sha256,'22023') OR
     NOT finality_protected_import_candidate.contract_expect_restore_failure_v1(
       'null-checkpoint',checkpoint.witness_set_id,checkpoint.epoch,NULL,'22023') OR
     NOT finality_protected_import_candidate.contract_expect_restore_failure_v1(
       'null-witness',NULL,checkpoint.epoch,checkpoint.checkpoint_sha256,'22023') THEN
    RAISE EXCEPTION 'restore anchor preflight contract failed';
  END IF;
  IF has_function_privilege('public',
       'finality_protected_import_candidate.restore_anchor_preflight_v1(text,bigint,text)'::regprocedure,'EXECUTE') THEN
    RAISE EXCEPTION 'PUBLIC can execute restore preflight';
  END IF;
END
$test$;

SELECT 'DATABASE_RESTORE_ANCHOR_OK';
