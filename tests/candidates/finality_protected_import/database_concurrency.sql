\set ON_ERROR_STOP on
CREATE EXTENSION dblink;

DO $test$
DECLARE
  holder_pid integer;
  package_value bytea := finality_protected_import_candidate.contract_package_v1('lock');
  package_sha text;
  projection bytea;
  state text;
  journal_before bigint;
  generation_before bigint;
  lock_key bigint := hashtextextended('w2cpay.finality-protected-import.v1' || chr(31) || 'import-lock', 0);
BEGIN
  PERFORM dblink_connect('import_holder','dbname=' || current_database());
  PERFORM dblink_exec('import_holder','BEGIN');
  SELECT pid INTO holder_pid
    FROM dblink('import_holder',format('SELECT pg_advisory_xact_lock(%s), pg_backend_pid()',lock_key))
      AS held(locked text,pid integer);
  IF holder_pid IS NULL OR NOT EXISTS (
    SELECT 1 FROM pg_locks WHERE pid=holder_pid AND locktype='advisory' AND granted
  ) THEN
    RAISE EXCEPTION 'holder advisory lock not evidenced';
  END IF;

  SELECT count(*) INTO STRICT journal_before FROM finality_protected_import_candidate.import_journal;
  SELECT generation INTO STRICT generation_before FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  package_sha := finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  projection := finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-lock','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,'projection_sha256',repeat('8',64),
    'previous_checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(
      finality_protected_import_candidate.contract_package_v1('a')),
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',8,'epoch',9,'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) || finality_protected_import_candidate.contract_checkpoint_projection_v1() || finality_protected_import_candidate.contract_artifact_digests_v1('lock'));
  BEGIN
    PERFORM finality_protected_import_candidate.import_external_receipt_v1('import-lock',package_value,projection);
    RAISE EXCEPTION 'contender acquired held import lock';
  EXCEPTION WHEN serialization_failure THEN
    GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
    IF state IS DISTINCT FROM '40001' THEN RAISE; END IF;
  END;

  IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal) IS DISTINCT FROM journal_before OR
	 (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts) IS DISTINCT FROM journal_before * 18 OR
     (SELECT count(*) FROM finality_protected_import_candidate.external_receipt_projection) IS DISTINCT FROM journal_before OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) IS DISTINCT FROM generation_before THEN
    RAISE EXCEPTION 'lock loser changed durable state';
  END IF;
  IF (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton) IS DISTINCT FROM generation_before THEN
    RAISE EXCEPTION 'lock loser advanced shared trust fence';
  END IF;
  PERFORM dblink_exec('import_holder','ROLLBACK');
  PERFORM dblink_disconnect('import_holder');
END
$test$;

DO $test$
DECLARE
  holder_pid integer;
  contender_pid integer;
  package_value bytea := finality_protected_import_candidate.contract_package_v1('serial');
  package_sha text;
  projection bytea;
  query_text text;
  evidenced boolean := false;
  sent integer;
  result_authorized boolean;
  generation_before bigint;
  journal_before bigint;
BEGIN
  package_sha := finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  projection := finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-serial','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,'projection_sha256',repeat('a',64),
    'previous_checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(
      finality_protected_import_candidate.contract_package_v1('a')),
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',8,'epoch',9,'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) || finality_protected_import_candidate.contract_checkpoint_projection_v1() || finality_protected_import_candidate.contract_artifact_digests_v1('serial'));
  SELECT generation INTO STRICT generation_before FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT count(*) INTO STRICT journal_before FROM finality_protected_import_candidate.import_journal;

  PERFORM dblink_connect('checkpoint_holder','dbname=' || current_database());
  PERFORM dblink_connect('checkpoint_contender','dbname=' || current_database());
  PERFORM dblink_exec('checkpoint_holder','BEGIN');
  SELECT pid INTO STRICT holder_pid FROM dblink('checkpoint_holder',
    'SELECT pg_backend_pid() FROM finality_protected_import_candidate.import_checkpoint WHERE singleton FOR UPDATE') AS held(pid integer);
  SELECT pid INTO STRICT contender_pid FROM dblink('checkpoint_contender','SELECT pg_backend_pid()') AS contender(pid integer);
  query_text := format(
    'SELECT * FROM finality_protected_import_candidate.import_external_receipt_v1(%L,decode(%L,''hex''),decode(%L,''hex''))',
    'import-serial',encode(package_value,'hex'),encode(projection,'hex'));
  SELECT dblink_send_query('checkpoint_contender',query_text) INTO sent;
  IF sent IS DISTINCT FROM 1 THEN RAISE EXCEPTION 'contender query was not sent'; END IF;

  FOR attempt IN 1..1000 LOOP
    SELECT holder_pid = ANY(pg_blocking_pids(contender_pid)) AND wait_event_type = 'Lock'
      INTO STRICT evidenced FROM pg_stat_activity WHERE pid = contender_pid;
    EXIT WHEN evidenced IS TRUE;
  END LOOP;
  IF evidenced IS DISTINCT FROM true OR holder_pid IS NULL OR contender_pid IS NULL OR holder_pid = contender_pid THEN
    RAISE EXCEPTION 'checkpoint row-lock blocking was not evidenced';
  END IF;
  IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal) IS DISTINCT FROM journal_before OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) IS DISTINCT FROM generation_before THEN
    RAISE EXCEPTION 'blocked contender changed durable state';
  END IF;

  PERFORM dblink_exec('checkpoint_holder','ROLLBACK');
  SELECT r.result_authorized INTO STRICT result_authorized
    FROM dblink_get_result('checkpoint_contender') AS r(
      disposition text,result_authorized boolean,package_sha256 text,
      previous_checkpoint_sha256 text,checkpoint_sha256 text,committed_at timestamptz,result_sha256 text,
      external_receipt_id uuid);
  IF result_authorized IS DISTINCT FROM true OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_journal) IS DISTINCT FROM journal_before + 1 OR
	 (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts) IS DISTINCT FROM (journal_before + 1) * 18 OR
     (SELECT count(*) FROM finality_protected_import_candidate.external_receipt_projection) IS DISTINCT FROM journal_before + 1 OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) IS DISTINCT FROM generation_before + 1 OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton) IS DISTINCT FROM generation_before + 1 OR
     (SELECT checkpoint_sha256 FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) IS DISTINCT FROM
       finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value) THEN
    RAISE EXCEPTION 'serialized contender did not commit exactly once';
  END IF;
  PERFORM dblink_disconnect('checkpoint_holder');
  PERFORM dblink_disconnect('checkpoint_contender');
END
$test$;

DO $test$
DECLARE
  holder_pid integer;
  contender_pid integer;
  package_value bytea := finality_protected_import_candidate.contract_package_v1('fence-order');
  package_sha text;
  projection bytea;
  query_text text;
  evidenced boolean := false;
  sent integer;
  result_authorized boolean;
  generation_before bigint;
  journal_before bigint;
BEGIN
  package_sha := finality_protected_import_candidate.contract_package_sha256_v1(package_value);
  projection := finality_protected_import_candidate.canonical_projection_v1(jsonb_build_object(
    'schema','w2cpay.finality-protected-import-database-projection.v1','verification_policy_version',1,
    'import_id','import-fence-order','import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(package_value),
    'package_sha256',package_sha,'projection_sha256',repeat('c',64),
    'previous_checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(
      finality_protected_import_candidate.contract_package_v1('serial')),
    'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(package_value),
    'previous_epoch',9,'epoch',10,'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
    finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
    finality_protected_import_candidate.contract_artifact_digests_v1('fence-order'));
  SELECT generation INTO STRICT generation_before FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
  SELECT count(*) INTO STRICT journal_before FROM finality_protected_import_candidate.import_journal;

  PERFORM dblink_connect('fence_holder','dbname=' || current_database());
  PERFORM dblink_connect('fence_contender','dbname=' || current_database());
  PERFORM dblink_exec('fence_holder','BEGIN');
  SELECT pid INTO STRICT holder_pid FROM dblink('fence_holder',
    'SELECT pg_backend_pid() FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton FOR UPDATE') AS held(pid integer);
  SELECT pid INTO STRICT contender_pid FROM dblink('fence_contender','SELECT pg_backend_pid()') AS contender(pid integer);
  query_text := format(
    'SELECT * FROM finality_protected_import_candidate.import_external_receipt_v1(%L,decode(%L,''hex''),decode(%L,''hex''))',
    'import-fence-order',encode(package_value,'hex'),encode(projection,'hex'));
  SELECT dblink_send_query('fence_contender',query_text) INTO sent;
  IF sent IS DISTINCT FROM 1 THEN RAISE EXCEPTION 'fence contender query was not sent'; END IF;
  FOR attempt IN 1..1000 LOOP
    SELECT holder_pid = ANY(pg_blocking_pids(contender_pid)) AND wait_event_type = 'Lock'
      INTO STRICT evidenced FROM pg_stat_activity WHERE pid = contender_pid;
    EXIT WHEN evidenced IS TRUE;
  END LOOP;
  IF evidenced IS DISTINCT FROM true THEN RAISE EXCEPTION 'shared fence blocking was not evidenced'; END IF;
  IF EXISTS (
    SELECT 1 FROM pg_locks
    WHERE pid=contender_pid AND relation='finality_protected_import_candidate.import_checkpoint'::regclass
  ) THEN
    RAISE EXCEPTION 'contender reached checkpoint before shared trust fence';
  END IF;
  IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal) IS DISTINCT FROM journal_before OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton) IS DISTINCT FROM generation_before OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) IS DISTINCT FROM generation_before THEN
    RAISE EXCEPTION 'fence-blocked contender changed state';
  END IF;

  PERFORM dblink_exec('fence_holder','ROLLBACK');
  SELECT r.result_authorized INTO STRICT result_authorized
    FROM dblink_get_result('fence_contender') AS r(
      disposition text,result_authorized boolean,package_sha256 text,
      previous_checkpoint_sha256 text,checkpoint_sha256 text,committed_at timestamptz,result_sha256 text,
      external_receipt_id uuid);
  IF result_authorized IS DISTINCT FROM true OR
     (SELECT count(*) FROM finality_protected_import_candidate.import_journal) IS DISTINCT FROM journal_before + 1 OR
     (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton) IS DISTINCT FROM generation_before + 1 OR
     (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton) IS DISTINCT FROM generation_before + 1 THEN
    RAISE EXCEPTION 'fence-serialized contender did not commit exactly once';
  END IF;
  PERFORM dblink_disconnect('fence_holder');
  PERFORM dblink_disconnect('fence_contender');
END
$test$;

CREATE FUNCTION finality_protected_import_candidate.contract_try_import_state_v1(
  p_import_id text,p_package bytea,p_projection bytea)
RETURNS text LANGUAGE plpgsql VOLATILE AS $helper$
DECLARE result_state text;
BEGIN
  PERFORM finality_protected_import_candidate.import_external_receipt_v1(
    p_import_id,p_package,p_projection);
  RETURN '00000';
EXCEPTION WHEN OTHERS THEN
  GET STACKED DIAGNOSTICS result_state=RETURNED_SQLSTATE;
  RETURN result_state;
END
$helper$;
REVOKE ALL ON FUNCTION
  finality_protected_import_candidate.contract_try_import_state_v1(text,bytea,bytea)
  FROM PUBLIC;

-- Two real packages are built from the same predecessor. The winner commits;
-- the blocked loser must re-read the protected checkpoint and fail stale with
-- no journal, artifact, receipt, checkpoint, or fence side effect.
DO $test$
DECLARE
  suffix text:=replace(gen_random_uuid()::text,'-','');
  winner_label text:='stale-winner-'||suffix;
  loser_label text:='stale-loser-'||suffix;
  winner_id text:='import-'||winner_label;
  loser_id text:='import-'||loser_label;
  winner_package bytea;
  loser_package bytea;
  winner_projection bytea;
  loser_projection bytea;
  checkpoint_before finality_protected_import_candidate.import_checkpoint%ROWTYPE;
  journal_before bigint;
  result_before bigint;
  artifact_before bigint;
  receipt_before bigint;
  fence_before bigint;
  winner_pid integer;
  loser_pid integer;
  winner_authorized boolean;
  loser_state text;
  query_text text;
  sent integer;
  evidenced boolean:=false;
  winner_connected boolean:=false;
  loser_connected boolean:=false;
BEGIN
  BEGIN
    SELECT * INTO STRICT checkpoint_before
      FROM finality_protected_import_candidate.import_checkpoint WHERE singleton;
    SELECT count(*) INTO STRICT journal_before
      FROM finality_protected_import_candidate.import_journal;
    SELECT count(*) INTO STRICT result_before
      FROM finality_protected_import_candidate.import_results;
    SELECT count(*) INTO STRICT artifact_before
      FROM finality_protected_import_candidate.import_artifacts;
    SELECT count(*) INTO STRICT receipt_before
      FROM finality_protected_import_candidate.external_receipt_projection;
    SELECT generation INTO STRICT fence_before
      FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton;

    winner_package:=finality_protected_import_candidate.contract_package_v1(winner_label);
    loser_package:=finality_protected_import_candidate.contract_package_v1(loser_label);
    winner_projection:=finality_protected_import_candidate.canonical_projection_v1(
      jsonb_build_object(
        'schema','w2cpay.finality-protected-import-database-projection.v1',
        'verification_policy_version',1,'import_id',winner_id,
        'import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(winner_package),
        'package_sha256',finality_protected_import_candidate.contract_package_sha256_v1(winner_package),
        'projection_sha256',encode(digest(winner_label||'-projection','sha256'),'hex'),
        'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
        'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(winner_package),
        'previous_epoch',checkpoint_before.epoch,'epoch',checkpoint_before.epoch+1,
        'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
      finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
      finality_protected_import_candidate.contract_artifact_digests_v1(winner_label));
    loser_projection:=finality_protected_import_candidate.canonical_projection_v1(
      jsonb_build_object(
        'schema','w2cpay.finality-protected-import-database-projection.v1',
        'verification_policy_version',1,'import_id',loser_id,
        'import_nonce_sha256',finality_protected_import_candidate.contract_package_nonce_sha256_v1(loser_package),
        'package_sha256',finality_protected_import_candidate.contract_package_sha256_v1(loser_package),
        'projection_sha256',encode(digest(loser_label||'-projection','sha256'),'hex'),
        'previous_checkpoint_sha256',checkpoint_before.checkpoint_sha256,
        'checkpoint_sha256',finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(loser_package),
        'previous_epoch',checkpoint_before.epoch,'epoch',checkpoint_before.epoch+1,
        'valid_until',to_char(clock_timestamp()+interval '10 minutes','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ||
      finality_protected_import_candidate.contract_checkpoint_projection_v1() ||
      finality_protected_import_candidate.contract_artifact_digests_v1(loser_label));

    PERFORM dblink_connect('stale_winner','dbname='||current_database());
    winner_connected:=true;
    PERFORM dblink_connect('stale_loser','dbname='||current_database());
    loser_connected:=true;
    PERFORM dblink_exec('stale_winner','BEGIN');
    query_text:=format(
      'SELECT pg_backend_pid(),imported.result_authorized FROM finality_protected_import_candidate.import_external_receipt_v1(%L,decode(%L,''hex''),decode(%L,''hex'')) AS imported',
      winner_id,encode(winner_package,'hex'),encode(winner_projection,'hex'));
    SELECT pid,result_authorized INTO STRICT winner_pid,winner_authorized
      FROM dblink('stale_winner',query_text)
        AS imported(pid integer,result_authorized boolean);
    IF winner_authorized IS DISTINCT FROM true OR winner_pid IS NULL THEN
      RAISE EXCEPTION 'stale-race winner did not stage an authorized import';
    END IF;

    SELECT pid INTO STRICT loser_pid
      FROM dblink('stale_loser','SELECT pg_backend_pid()') AS backend(pid integer);
    query_text:=format(
      'SELECT finality_protected_import_candidate.contract_try_import_state_v1(%L,decode(%L,''hex''),decode(%L,''hex''))',
      loser_id,encode(loser_package,'hex'),encode(loser_projection,'hex'));
    SELECT dblink_send_query('stale_loser',query_text) INTO STRICT sent;
    IF sent IS DISTINCT FROM 1 THEN RAISE EXCEPTION 'stale-race loser was not sent'; END IF;
    FOR attempt IN 1..1000 LOOP
      SELECT winner_pid=ANY(pg_blocking_pids(loser_pid)) AND
             wait_event_type IS NOT DISTINCT FROM 'Lock'
        INTO STRICT evidenced FROM pg_stat_activity WHERE pid=loser_pid;
      EXIT WHEN evidenced IS TRUE;
      PERFORM pg_sleep(0.005);
    END LOOP;
    IF evidenced IS DISTINCT FROM true OR winner_pid=loser_pid THEN
      RAISE EXCEPTION 'stale-race loser was not blocked by winner';
    END IF;
    IF (SELECT count(*) FROM finality_protected_import_candidate.import_journal)
         IS DISTINCT FROM journal_before THEN
      RAISE EXCEPTION 'uncommitted stale-race winner became visible';
    END IF;

    PERFORM dblink_exec('stale_winner','COMMIT');
    SELECT result_state INTO STRICT loser_state
      FROM dblink_get_result('stale_loser') AS rejected(result_state text);
    IF loser_state IS DISTINCT FROM '23514' OR
       (SELECT count(*) FROM finality_protected_import_candidate.import_journal)
         IS DISTINCT FROM journal_before+1 OR
       (SELECT count(*) FROM finality_protected_import_candidate.import_results)
         IS DISTINCT FROM result_before+1 OR
       (SELECT count(*) FROM finality_protected_import_candidate.import_artifacts)
         IS DISTINCT FROM artifact_before+18 OR
       (SELECT count(*) FROM finality_protected_import_candidate.external_receipt_projection)
         IS DISTINCT FROM receipt_before+1 OR
       (SELECT generation FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)
         IS DISTINCT FROM checkpoint_before.generation+1 OR
       (SELECT generation FROM finality_protected_import_candidate.shared_trust_fence WHERE singleton)
         IS DISTINCT FROM fence_before+1 OR
       (SELECT checkpoint_sha256 FROM finality_protected_import_candidate.import_checkpoint WHERE singleton)
         IS DISTINCT FROM finality_protected_import_candidate.contract_anchor_checkpoint_sha256_v1(winner_package) OR
       NOT EXISTS (SELECT 1 FROM finality_protected_import_candidate.import_journal WHERE import_id=winner_id) OR
       EXISTS (SELECT 1 FROM finality_protected_import_candidate.import_journal WHERE import_id=loser_id) THEN
      RAISE EXCEPTION 'stale-race loser was not rejected with winner-only state';
    END IF;

    PERFORM dblink_disconnect('stale_winner'); winner_connected:=false;
    PERFORM dblink_disconnect('stale_loser'); loser_connected:=false;
  EXCEPTION WHEN OTHERS THEN
    IF loser_connected THEN
      BEGIN PERFORM dblink_cancel_query('stale_loser'); EXCEPTION WHEN OTHERS THEN NULL; END;
      BEGIN PERFORM dblink_disconnect('stale_loser'); EXCEPTION WHEN OTHERS THEN NULL; END;
    END IF;
    IF winner_connected THEN
      BEGIN PERFORM dblink_cancel_query('stale_winner'); EXCEPTION WHEN OTHERS THEN NULL; END;
      BEGIN PERFORM dblink_disconnect('stale_winner'); EXCEPTION WHEN OTHERS THEN NULL; END;
    END IF;
    RAISE;
  END;
END
$test$;

DROP FUNCTION
  finality_protected_import_candidate.contract_try_import_state_v1(text,bytea,bytea);

DROP EXTENSION dblink;
SELECT 'DATABASE_CONCURRENCY_OK';
