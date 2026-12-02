\set ON_ERROR_STOP on

CREATE EXTENSION dblink;

DO $test$
DECLARE
  holder_pid integer;
  contender_pid integer;
  settlement_replayed boolean;
  outbound_authorized boolean;
  package_value bytea := finality_protected_import_candidate.contract_package_v1('activation-share');
  package_sha text;
  projection bytea;
  query_text text;
  evidenced boolean := false;
  sent integer;
  result_authorized boolean;
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  activation_fence_before bigint;
  isolated_fence_before bigint;
  journal_before bigint;
  advances_before bigint;
  denials_before bigint;
BEGIN
  SELECT * INTO STRICT checkpoint_before
    FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT generation INTO STRICT activation_fence_before
    FROM finality_activation_fence_candidate.trust_fence WHERE singleton;
  SELECT generation INTO STRICT isolated_fence_before
    FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
  SELECT count(*) INTO STRICT journal_before
    FROM finality_protected_import_candidate.import_journal;
  SELECT count(*) INTO STRICT advances_before
    FROM finality_protected_import_candidate.activation_fence_advances;
  SELECT count(*) INTO STRICT denials_before
    FROM finality_activation_fence_candidate.effect_admission_denials;

  package_sha := finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  projection := finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-activation-share','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,'projection_sha256',repeat('7',64),
    'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',checkpoint_before.epoch,'epoch',checkpoint_before.epoch+1,
    'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
    finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
    finality_protected_import_candidate.contract_artifact_digests_v1('activation-share'));

  PERFORM dblink_connect('activation_share_holder','dbname=' || current_database());
  PERFORM dblink_connect('activation_share_contender','dbname=' || current_database());
  PERFORM dblink_exec('activation_share_holder','BEGIN');
  SELECT pid,replayed,authorized
    INTO STRICT holder_pid,settlement_replayed,outbound_authorized
    FROM dblink('activation_share_holder',
    'SELECT pg_backend_pid(),replay.result_replayed,admission.result_authorized
       FROM finality_activation_fence_candidate.settlement_effects AS effect
       CROSS JOIN LATERAL finality_activation_fence_candidate.settle_v1(
         effect.decision_id,effect.idempotency_key) AS replay
       CROSS JOIN LATERAL finality_activation_fence_candidate.outbound_admit_v1(
         effect.id,''CLAIM'') AS admission
      ORDER BY effect.effect_sequence
      LIMIT 1')
    AS held(pid integer,replayed boolean,authorized boolean);
  IF settlement_replayed IS DISTINCT FROM true OR outbound_authorized IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'holder did not perform denied settlement/sender readback';
  END IF;
  SELECT pid INTO STRICT contender_pid FROM dblink('activation_share_contender','SELECT pg_backend_pid()')
    AS contender(pid integer);

  query_text := format(
    'SELECT * FROM finality_protected_import_candidate.import_external_receipt_v1(%L,decode(%L,''hex''),decode(%L,''hex''))',
    'import-activation-share',encode(package_value,'hex'),encode(projection,'hex'));
  SELECT dblink_send_query('activation_share_contender',query_text) INTO STRICT sent;
  IF sent IS DISTINCT FROM 1 THEN RAISE EXCEPTION 'activation contender query was not sent'; END IF;

  FOR attempt IN 1..1000 LOOP
    SELECT holder_pid = ANY(pg_blocking_pids(contender_pid)) AND wait_event_type='Lock'
      INTO STRICT evidenced FROM pg_stat_activity WHERE pid=contender_pid;
    EXIT WHEN evidenced IS TRUE;
  END LOOP;
  IF evidenced IS DISTINCT FROM true OR holder_pid IS NULL OR contender_pid IS NULL OR holder_pid=contender_pid THEN
    RAISE EXCEPTION 'settlement readback FOR SHARE blocking was not evidenced';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_locks
     WHERE pid=contender_pid
       AND relation='finality_protected_import_candidate.import_checkpoint'::regclass
  ) THEN
    RAISE EXCEPTION 'activation-blocked contender reached checkpoint';
  END IF;
  IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal) IS DISTINCT FROM journal_before OR
     (SELECT count(*) FROM finality_protected_import_candidate.activation_fence_advances) IS DISTINCT FROM advances_before OR
     (SELECT generation FROM finality_activation_fence_candidate.trust_fence WHERE singleton) IS DISTINCT FROM activation_fence_before OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton) IS DISTINCT FROM isolated_fence_before OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) IS DISTINCT FROM checkpoint_before.generation THEN
    RAISE EXCEPTION 'activation-blocked contender changed durable state';
  END IF;

  PERFORM dblink_exec('activation_share_holder','ROLLBACK');
  SELECT r.result_authorized INTO STRICT result_authorized
    FROM dblink_get_result('activation_share_contender') AS r(
      disposition text,result_authorized boolean,package_sha256 text,
      previous_checkpoint_sha256 text,checkpoint_sha256 text,committed_at timestamptz,result_sha256 text,
      external_receipt_id uuid);
  IF result_authorized IS DISTINCT FROM true OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_journal) IS DISTINCT FROM journal_before+1 OR
     (SELECT count(*) FROM finality_protected_import_candidate.activation_fence_advances) IS DISTINCT FROM advances_before+1 OR
     (SELECT generation FROM finality_activation_fence_candidate.trust_fence WHERE singleton) IS DISTINCT FROM activation_fence_before+1 OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton) IS DISTINCT FROM isolated_fence_before OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) IS DISTINCT FROM checkpoint_before.generation+1 OR
     (SELECT checkpoint_sha256 FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) IS DISTINCT FROM
       finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value) THEN
    RAISE EXCEPTION 'activation-serialized contender did not commit exactly once';
  END IF;
  IF (SELECT count(*) FROM finality_activation_fence_candidate.effect_admission_denials) IS DISTINCT FROM denials_before THEN
    RAISE EXCEPTION 'rolled-back sender readback left a denial';
  END IF;

  PERFORM dblink_disconnect('activation_share_holder');
  PERFORM dblink_disconnect('activation_share_contender');
END
$test$;

-- Keep the failed fixture attempt inside a subtransaction so the asynchronous
-- dblink contender can report the guard SQLSTATE without retaining any of the
-- fixture's writes. This helper is test-local and is dropped below.
CREATE FUNCTION finality_activation_fence_candidate.contract_try_seed_fixture_without_reset_v1(
  p_case text
)
RETURNS text
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path=pg_catalog,finality_activation_fence_candidate,pg_temp
AS $helper$
DECLARE
  result_state text;
BEGIN
  PERFORM finality_activation_fence_candidate.contract_seed_fixture_v1(
    p_case,2,interval '10 minutes');
  RETURN '00000';
EXCEPTION WHEN OTHERS THEN
  GET STACKED DIAGNOSTICS result_state=RETURNED_SQLSTATE;
  RETURN result_state;
END
$helper$;
REVOKE ALL ON FUNCTION
  finality_activation_fence_candidate.contract_try_seed_fixture_without_reset_v1(text)
  FROM PUBLIC;

-- Receipt INSERT wins: its guard keeps a SHARE lock until commit. The
-- revocation import must wait, then observe and contain the committed receipt.
DO $test$
DECLARE
  random_suffix text:=replace(pg_catalog.gen_random_uuid()::text,'-','');
  receipt_case text:='receipt-revocation-a-'||random_suffix;
  package_label text:='rr-a-'||random_suffix;
  import_id_value text:='import-'||package_label;
  receipt_id uuid:=finality_activation_fence_candidate.contract_uuid_v1(
    receipt_case||':receipt');
  receipt_build bytea:=finality_activation_fence_candidate.test_digest_v1(
    receipt_case||':verifier-build');
  package_value bytea:=finality_protected_import_candidate.contract_package_v1(
    package_label);
  package_sha text;
  projection bytea;
  targets jsonb;
  target jsonb:=jsonb_build_object(
    'kind','VERIFIER_BUILD','value',encode(receipt_build,'hex'));
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  fence_before bigint;
  isolated_fence_before bigint;
  journal_before bigint;
  advances_before bigint;
  invalidations_before bigint;
  receipts_before bigint;
  holder_pid integer;
  contender_pid integer;
  seeded_receipt_id uuid;
  query_text text;
  sent integer;
  evidenced boolean:=false;
  result_authorized boolean;
  matching_invalidations bigint;
  holder_connected boolean:=false;
  contender_connected boolean:=false;
BEGIN
  BEGIN
    SELECT * INTO STRICT checkpoint_before
      FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
    SELECT generation INTO STRICT fence_before
      FROM finality_activation_fence_candidate.trust_fence WHERE singleton;
    SELECT generation INTO STRICT isolated_fence_before
      FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
    SELECT count(*) INTO STRICT journal_before
      FROM finality_protected_import_candidate.import_journal;
    SELECT count(*) INTO STRICT advances_before
      FROM finality_protected_import_candidate.activation_fence_advances;
    SELECT count(*) INTO STRICT invalidations_before
      FROM finality_activation_fence_candidate.trust_invalidations;
    SELECT count(*) INTO STRICT receipts_before
      FROM finality_activation_fence_candidate.external_receipts;
    SELECT jsonb_agg(candidate ORDER BY candidate->>'kind' COLLATE "C",
             candidate->>'value' COLLATE "C")
      INTO STRICT targets
      FROM (
        SELECT value AS candidate
          FROM jsonb_array_elements(checkpoint_before.revoked_targets)
        UNION ALL
        SELECT target
      ) AS combined;
    IF targets IS NULL OR
       (checkpoint_before.revoked_targets @> jsonb_build_array(target))
         IS DISTINCT FROM false THEN
      RAISE EXCEPTION 'receipt-first test did not create a fresh revocation target';
    END IF;

    package_sha:=finality_protected_import_candidate.contract_package_sha256_v1(
      package_value);
    projection:=finality_protected_import_candidate.canonical_projection_v1(
      jsonb_build_object(
        'schema','w2cpay.finality-protected-import-database-projection.v1',
        'verification_policy_version',1,
        'import_id',import_id_value,
        'import_nonce_sha256',
          finality_protected_import_candidate.contract_package_nonce_sha256_v1(
            package_value),
        'package_sha256',package_sha,
        'projection_sha256',encode(digest(package_label||'-projection','sha256'),'hex'),
        'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
        'checkpoint_sha256',
          finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(
            package_value),
        'previous_epoch',checkpoint_before.epoch,
        'epoch',checkpoint_before.epoch+1,
        'valid_until',to_char(clock_timestamp()+interval '10 minutes',
          'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
      finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
      jsonb_build_object(
        'revocation_sequence',checkpoint_before.revocation_sequence+1,
        'current_revocation_sha256',encode(digest(
          package_label||'-revocation','sha256'),'hex'),
        'revoked_targets_json',targets::text) ||
      finality_protected_import_candidate.contract_artifact_digests_v1(
        package_label));

    PERFORM dblink_connect('receipt_revocation_a_holder',
      'dbname='||current_database());
    holder_connected:=true;
    PERFORM dblink_connect('receipt_revocation_a_contender',
      'dbname='||current_database());
    contender_connected:=true;
    PERFORM dblink_exec('receipt_revocation_a_holder','BEGIN');

    query_text:=format(
      'SELECT pg_backend_pid(),(fixture->>''receipt_id'')::uuid
         FROM (SELECT finality_activation_fence_candidate.contract_seed_fixture_v1(
           %L,2,interval ''10 minutes'') AS fixture) AS seeded',receipt_case);
    SELECT pid,returned_receipt_id
      INTO STRICT holder_pid,seeded_receipt_id
      FROM dblink('receipt_revocation_a_holder',query_text)
        AS seeded(pid integer,returned_receipt_id uuid);
    IF holder_pid IS NULL OR seeded_receipt_id IS DISTINCT FROM receipt_id THEN
      RAISE EXCEPTION 'receipt-first holder did not create the expected receipt';
    END IF;

    SELECT pid INTO STRICT contender_pid
      FROM dblink('receipt_revocation_a_contender','SELECT pg_backend_pid()')
        AS contender(pid integer);
    query_text:=format(
      'SELECT * FROM finality_protected_import_candidate.import_external_receipt_v1(
        %L,decode(%L,''hex''),decode(%L,''hex''))',
      import_id_value,encode(package_value,'hex'),encode(projection,'hex'));
    SELECT dblink_send_query('receipt_revocation_a_contender',query_text)
      INTO STRICT sent;
    IF sent IS DISTINCT FROM 1 THEN
      RAISE EXCEPTION 'receipt-first revocation contender query was not sent';
    END IF;

    FOR attempt IN 1..1000 LOOP
      SELECT holder_pid=ANY(pg_blocking_pids(contender_pid)) AND
             wait_event_type IS NOT DISTINCT FROM 'Lock'
        INTO STRICT evidenced
        FROM pg_stat_activity WHERE pid=contender_pid;
      EXIT WHEN evidenced IS TRUE;
      PERFORM pg_sleep(0.005);
    END LOOP;
    IF evidenced IS DISTINCT FROM true OR contender_pid IS NULL OR
       holder_pid=contender_pid THEN
      RAISE EXCEPTION 'receipt-first SHARE lock did not block revocation import';
    END IF;
    IF (SELECT count(*) FROM finality_activation_fence_candidate.external_receipts
          WHERE id=receipt_id) IS DISTINCT FROM 0 OR
       (SELECT count(*) FROM finality_protected_import_candidate.import_journal)
         IS DISTINCT FROM journal_before OR
       (SELECT count(*) FROM finality_protected_import_candidate.activation_fence_advances)
         IS DISTINCT FROM advances_before OR
       (SELECT count(*) FROM finality_activation_fence_candidate.trust_invalidations)
         IS DISTINCT FROM invalidations_before OR
       (SELECT generation FROM finality_activation_fence_candidate.trust_fence
          WHERE singleton) IS DISTINCT FROM fence_before OR
       (SELECT generation FROM finality_protected_import_candidate.import_checkpoint
          WHERE singleton) IS DISTINCT FROM checkpoint_before.generation THEN
      RAISE EXCEPTION 'receipt-first blocked import changed visible durable state';
    END IF;

    PERFORM dblink_exec('receipt_revocation_a_holder','COMMIT');
    SELECT imported.result_authorized INTO STRICT result_authorized
      FROM dblink_get_result('receipt_revocation_a_contender') AS imported(
        disposition text,result_authorized boolean,package_sha256 text,
        previous_checkpoint_sha256 text,checkpoint_sha256 text,
        committed_at timestamptz,result_sha256 text,external_receipt_id uuid);
    SELECT count(*) INTO STRICT matching_invalidations
      FROM finality_activation_fence_candidate.trust_invalidations
     WHERE cause_kind='EXTERNAL_RECEIPT' AND cause_id=receipt_id
       AND generation_before=fence_before AND generation_after=fence_before+1;
    IF result_authorized IS DISTINCT FROM true OR
       (SELECT count(*) FROM finality_activation_fence_candidate.external_receipts)
         IS DISTINCT FROM receipts_before+1 OR
       (SELECT count(*) FROM finality_activation_fence_candidate.external_receipts
          WHERE id=receipt_id AND verifier_build_sha256=receipt_build)
         IS DISTINCT FROM 1 OR
       matching_invalidations IS DISTINCT FROM 1 OR
       (SELECT count(*) FROM finality_activation_fence_candidate.trust_invalidations)
         IS DISTINCT FROM invalidations_before+1 OR
       (SELECT count(*) FROM finality_protected_import_candidate.import_journal)
         IS DISTINCT FROM journal_before+1 OR
       (SELECT count(*) FROM finality_protected_import_candidate.activation_fence_advances)
         IS DISTINCT FROM advances_before+1 OR
       (SELECT generation FROM finality_activation_fence_candidate.trust_fence
          WHERE singleton) IS DISTINCT FROM fence_before+2 OR
       (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence
          WHERE singleton) IS DISTINCT FROM isolated_fence_before OR
       (SELECT generation FROM finality_protected_import_candidate.import_checkpoint
          WHERE singleton) IS DISTINCT FROM checkpoint_before.generation+1 OR
       ((SELECT revoked_targets
           FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)
         @> jsonb_build_array(target)) IS DISTINCT FROM true OR
       (EXISTS (
         SELECT 1 FROM finality_protected_import_candidate.activation_fence_advances AS advance
          WHERE advance.import_id=import_id_value
            AND generation_before=fence_before+1
            AND generation_after=fence_before+2)) IS DISTINCT FROM true THEN
      RAISE EXCEPTION 'receipt-first revocation did not contain and invalidate receipt';
    END IF;

    PERFORM dblink_disconnect('receipt_revocation_a_holder');
    holder_connected:=false;
    PERFORM dblink_disconnect('receipt_revocation_a_contender');
    contender_connected:=false;
  EXCEPTION WHEN OTHERS THEN
    IF contender_connected THEN
      BEGIN
        PERFORM dblink_cancel_query('receipt_revocation_a_contender');
      EXCEPTION WHEN OTHERS THEN NULL;
      END;
      BEGIN
        PERFORM dblink_disconnect('receipt_revocation_a_contender');
      EXCEPTION WHEN OTHERS THEN NULL;
      END;
    END IF;
    IF holder_connected THEN
      BEGIN
        PERFORM dblink_cancel_query('receipt_revocation_a_holder');
      EXCEPTION WHEN OTHERS THEN NULL;
      END;
      BEGIN
        PERFORM dblink_disconnect('receipt_revocation_a_holder');
      EXCEPTION WHEN OTHERS THEN NULL;
      END;
    END IF;
    RAISE;
  END;
END
$test$;

-- Revocation import wins: keep its UPDATE lock and new checkpoint uncommitted.
-- The receipt INSERT must wait and, after commit, reject the revoked build.
DO $test$
DECLARE
  random_suffix text:=replace(pg_catalog.gen_random_uuid()::text,'-','');
  receipt_case text:='receipt-revocation-b-'||random_suffix;
  package_label text:='rr-b-'||random_suffix;
  import_id_value text:='import-'||package_label;
  receipt_id uuid:=finality_activation_fence_candidate.contract_uuid_v1(
    receipt_case||':receipt');
  receipt_build bytea:=finality_activation_fence_candidate.test_digest_v1(
    receipt_case||':verifier-build');
  package_value bytea:=finality_protected_import_candidate.contract_package_v1(
    package_label);
  package_sha text;
  projection bytea;
  targets jsonb;
  target jsonb:=jsonb_build_object(
    'kind','VERIFIER_BUILD','value',encode(receipt_build,'hex'));
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  fence_before bigint;
  isolated_fence_before bigint;
  journal_before bigint;
  advances_before bigint;
  invalidations_before bigint;
  receipts_before bigint;
  holder_pid integer;
  contender_pid integer;
  holder_authorized boolean;
  query_text text;
  sent integer;
  evidenced boolean:=false;
  contender_state text;
  holder_connected boolean:=false;
  contender_connected boolean:=false;
BEGIN
  BEGIN
    SELECT * INTO STRICT checkpoint_before
      FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
    SELECT generation INTO STRICT fence_before
      FROM finality_activation_fence_candidate.trust_fence WHERE singleton;
    SELECT generation INTO STRICT isolated_fence_before
      FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;
    SELECT count(*) INTO STRICT journal_before
      FROM finality_protected_import_candidate.import_journal;
    SELECT count(*) INTO STRICT advances_before
      FROM finality_protected_import_candidate.activation_fence_advances;
    SELECT count(*) INTO STRICT invalidations_before
      FROM finality_activation_fence_candidate.trust_invalidations;
    SELECT count(*) INTO STRICT receipts_before
      FROM finality_activation_fence_candidate.external_receipts;
    SELECT jsonb_agg(candidate ORDER BY candidate->>'kind' COLLATE "C",
             candidate->>'value' COLLATE "C")
      INTO STRICT targets
      FROM (
        SELECT value AS candidate
          FROM jsonb_array_elements(checkpoint_before.revoked_targets)
        UNION ALL
        SELECT target
      ) AS combined;
    IF targets IS NULL OR
       (checkpoint_before.revoked_targets @> jsonb_build_array(target))
         IS DISTINCT FROM false THEN
      RAISE EXCEPTION 'revocation-first test did not create a fresh revocation target';
    END IF;

    package_sha:=finality_protected_import_candidate.contract_package_sha256_v1(
      package_value);
    projection:=finality_protected_import_candidate.canonical_projection_v1(
      jsonb_build_object(
        'schema','w2cpay.finality-protected-import-database-projection.v1',
        'verification_policy_version',1,
        'import_id',import_id_value,
        'import_nonce_sha256',
          finality_protected_import_candidate.contract_package_nonce_sha256_v1(
            package_value),
        'package_sha256',package_sha,
        'projection_sha256',encode(digest(package_label||'-projection','sha256'),'hex'),
        'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
        'checkpoint_sha256',
          finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(
            package_value),
        'previous_epoch',checkpoint_before.epoch,
        'epoch',checkpoint_before.epoch+1,
        'valid_until',to_char(clock_timestamp()+interval '10 minutes',
          'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
      finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
      jsonb_build_object(
        'revocation_sequence',checkpoint_before.revocation_sequence+1,
        'current_revocation_sha256',encode(digest(
          package_label||'-revocation','sha256'),'hex'),
        'revoked_targets_json',targets::text) ||
      finality_protected_import_candidate.contract_artifact_digests_v1(
        package_label));

    PERFORM dblink_connect('receipt_revocation_b_holder',
      'dbname='||current_database());
    holder_connected:=true;
    PERFORM dblink_connect('receipt_revocation_b_contender',
      'dbname='||current_database());
    contender_connected:=true;
    PERFORM dblink_exec('receipt_revocation_b_holder','BEGIN');

    query_text:=format(
      'SELECT pg_backend_pid(),imported.result_authorized
         FROM finality_protected_import_candidate.import_external_receipt_v1(
           %L,decode(%L,''hex''),decode(%L,''hex'')) AS imported',
      import_id_value,encode(package_value,'hex'),encode(projection,'hex'));
    SELECT pid,result_authorized
      INTO STRICT holder_pid,holder_authorized
      FROM dblink('receipt_revocation_b_holder',query_text)
        AS imported(pid integer,result_authorized boolean);
    IF holder_pid IS NULL OR holder_authorized IS DISTINCT FROM true THEN
      RAISE EXCEPTION 'revocation-first holder did not stage authorized import';
    END IF;

    SELECT pid INTO STRICT contender_pid
      FROM dblink('receipt_revocation_b_contender','SELECT pg_backend_pid()')
        AS contender(pid integer);
    query_text:=format(
      'SELECT finality_activation_fence_candidate.contract_try_seed_fixture_without_reset_v1(%L)',
      receipt_case);
    SELECT dblink_send_query('receipt_revocation_b_contender',query_text)
      INTO STRICT sent;
    IF sent IS DISTINCT FROM 1 THEN
      RAISE EXCEPTION 'revocation-first receipt contender query was not sent';
    END IF;

    FOR attempt IN 1..1000 LOOP
      SELECT holder_pid=ANY(pg_blocking_pids(contender_pid)) AND
             wait_event_type IS NOT DISTINCT FROM 'Lock'
        INTO STRICT evidenced
        FROM pg_stat_activity WHERE pid=contender_pid;
      EXIT WHEN evidenced IS TRUE;
      PERFORM pg_sleep(0.005);
    END LOOP;
    IF evidenced IS DISTINCT FROM true OR contender_pid IS NULL OR
       holder_pid=contender_pid THEN
      RAISE EXCEPTION 'revocation-first UPDATE lock did not block receipt insert';
    END IF;
    IF (SELECT count(*) FROM finality_activation_fence_candidate.external_receipts
          WHERE id=receipt_id) IS DISTINCT FROM 0 OR
       (SELECT count(*) FROM finality_activation_fence_candidate.external_receipts)
         IS DISTINCT FROM receipts_before OR
       (SELECT count(*) FROM finality_protected_import_candidate.import_journal)
         IS DISTINCT FROM journal_before OR
       (SELECT count(*) FROM finality_protected_import_candidate.activation_fence_advances)
         IS DISTINCT FROM advances_before OR
       (SELECT count(*) FROM finality_activation_fence_candidate.trust_invalidations)
         IS DISTINCT FROM invalidations_before OR
       (SELECT generation FROM finality_activation_fence_candidate.trust_fence
          WHERE singleton) IS DISTINCT FROM fence_before OR
       (SELECT generation FROM finality_protected_import_candidate.import_checkpoint
          WHERE singleton) IS DISTINCT FROM checkpoint_before.generation THEN
      RAISE EXCEPTION 'revocation-first uncommitted import leaked durable state';
    END IF;

    PERFORM dblink_exec('receipt_revocation_b_holder','COMMIT');
    SELECT result_state INTO STRICT contender_state
      FROM dblink_get_result('receipt_revocation_b_contender')
        AS rejected(result_state text);
    IF contender_state IS DISTINCT FROM '23514' OR
       (SELECT count(*) FROM finality_activation_fence_candidate.external_receipts)
         IS DISTINCT FROM receipts_before OR
       (SELECT count(*) FROM finality_activation_fence_candidate.external_receipts
          WHERE id=receipt_id) IS DISTINCT FROM 0 OR
       (SELECT count(*) FROM finality_activation_fence_candidate.trust_invalidations)
         IS DISTINCT FROM invalidations_before OR
       (SELECT count(*) FROM finality_protected_import_candidate.import_journal)
         IS DISTINCT FROM journal_before+1 OR
       (SELECT count(*) FROM finality_protected_import_candidate.activation_fence_advances)
         IS DISTINCT FROM advances_before+1 OR
       (SELECT generation FROM finality_activation_fence_candidate.trust_fence
          WHERE singleton) IS DISTINCT FROM fence_before+1 OR
       (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence
          WHERE singleton) IS DISTINCT FROM isolated_fence_before OR
       (SELECT generation FROM finality_protected_import_candidate.import_checkpoint
          WHERE singleton) IS DISTINCT FROM checkpoint_before.generation+1 OR
       ((SELECT revoked_targets
           FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)
         @> jsonb_build_array(target)) IS DISTINCT FROM true OR
       (EXISTS (
         SELECT 1 FROM finality_protected_import_candidate.activation_fence_advances AS advance
          WHERE advance.import_id=import_id_value
            AND generation_before=fence_before
            AND generation_after=fence_before+1)) IS DISTINCT FROM true THEN
      RAISE EXCEPTION 'revocation-first receipt was not rejected fail-closed';
    END IF;

    PERFORM dblink_disconnect('receipt_revocation_b_holder');
    holder_connected:=false;
    PERFORM dblink_disconnect('receipt_revocation_b_contender');
    contender_connected:=false;
  EXCEPTION WHEN OTHERS THEN
    IF contender_connected THEN
      BEGIN
        PERFORM dblink_cancel_query('receipt_revocation_b_contender');
      EXCEPTION WHEN OTHERS THEN NULL;
      END;
      BEGIN
        PERFORM dblink_disconnect('receipt_revocation_b_contender');
      EXCEPTION WHEN OTHERS THEN NULL;
      END;
    END IF;
    IF holder_connected THEN
      BEGIN
        PERFORM dblink_cancel_query('receipt_revocation_b_holder');
      EXCEPTION WHEN OTHERS THEN NULL;
      END;
      BEGIN
        PERFORM dblink_disconnect('receipt_revocation_b_holder');
      EXCEPTION WHEN OTHERS THEN NULL;
      END;
    END IF;
    RAISE;
  END;
END
$test$;

DROP FUNCTION
  finality_activation_fence_candidate.contract_try_seed_fixture_without_reset_v1(text);
DROP EXTENSION dblink;
SELECT 'ACTIVATION_CONCURRENCY_OK';
