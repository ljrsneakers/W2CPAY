\set ON_ERROR_STOP on

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_exact_v2_principal_a') THEN
    CREATE ROLE w2cpay_fa_exact_v2_principal_a NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_exact_v2_principal_b') THEN
    CREATE ROLE w2cpay_fa_exact_v2_principal_b NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'w2cpay_fa_exact_v2_verifier_primary') THEN
    CREATE ROLE w2cpay_fa_exact_v2_verifier_primary NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$roles$;
GRANT w2cpay_fa_exact_v2_mutator, w2cpay_fa_exact_v2_resolver,
      w2cpay_fa_exact_v2_archiver TO w2cpay_fa_exact_v2_principal_a;
GRANT w2cpay_fa_exact_v2_mutator, w2cpay_fa_exact_v2_resolver
  TO w2cpay_fa_exact_v2_principal_b;
GRANT w2cpay_fa_exact_v2_verifier TO w2cpay_fa_exact_v2_verifier_primary;

INSERT INTO finality_anchor_exact_result_ledger_v2_candidate.state_namespaces(state_namespace)
VALUES ('floor.primary'), ('floor.secondary');
INSERT INTO finality_anchor_exact_result_ledger_v2_candidate.principal_authorizations(
  actor_role, principal_id, principal_binding_sha256, authorization_generation,
  state_namespace, active, may_mutate, may_resolve, may_tombstone
) VALUES
  ('w2cpay_fa_exact_v2_principal_a', 'principal.primary', repeat('b',64), 7,
   'floor.primary', true, true, true, true),
  ('w2cpay_fa_exact_v2_principal_b', 'principal.secondary', repeat('c',64), 11,
   'floor.secondary', true, true, true, false);
INSERT INTO finality_anchor_exact_result_ledger_v2_candidate.trust_policies(
  state_namespace,policy_generation,minimum_anchor_trust_sequence,policy_floor_sha256
) VALUES
  ('floor.primary',3,17,repeat('7',64)),
  ('floor.secondary',3,17,repeat('6',64));
INSERT INTO finality_anchor_exact_result_ledger_v2_candidate.verifier_authorizations(
  actor_role,state_namespace,active
) VALUES ('w2cpay_fa_exact_v2_verifier_primary','floor.primary',true);
INSERT INTO finality_anchor_exact_result_ledger_v2_candidate.state_versions(
  state_namespace, state_sequence, previous_state_sequence, current_checkpoint_sha256,
  pending_prepare_sha256, pending_state_sha256, pending_transition_operation, result_id
) VALUES
  ('floor.primary', 1, 0,
   finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.primary"}','UTF8')),
   repeat('0',64), repeat('0',64), '', NULL),
  ('floor.secondary', 1, 0,
   finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.secondary"}','UTF8')),
   repeat('0',64), repeat('0',64), '', NULL);

CREATE TEMPORARY TABLE exact_result_fixture (
  fixture_name text PRIMARY KEY,
  request_raw bytea NOT NULL,
  evidence_raw bytea NOT NULL,
  artifact_raw bytea NOT NULL,
  response_raw bytea NOT NULL,
  receipt_raw bytea NOT NULL,
  query_raw bytea NOT NULL,
  pending_state_sha256 text NOT NULL,
  historical_trust_store_raw bytea NOT NULL,
  before_checkpoint_raw bytea NOT NULL,
  before_prepare_raw bytea NOT NULL
);
GRANT SELECT ON exact_result_fixture TO
  w2cpay_fa_exact_v2_principal_a, w2cpay_fa_exact_v2_principal_b;

WITH evidence AS (
  SELECT convert_to(
    '{"schema":"w2cpay.finality-anchor-prepare-evidence.v2","current_epoch":41,"current_floor_sha256":"' || repeat('d',64) ||
    '","next_epoch":42,"next_floor_sha256":"' || repeat('e',64) ||
    '","handoff_receipt_sha256":"' || repeat('f',64) ||
    '","pending_state_sha256":"' || repeat('8',64) ||
    '","transition_operation":"commit-bundle"}', 'UTF8') AS raw
), request_value AS (
  SELECT raw AS evidence_raw, convert_to(
    '{"schema":"w2cpay.finality-anchor-mutation-request.v2","request_id":"request.primary.prepare","idempotency_key":"idem.primary.prepare",' ||
    '"operation":"prepare","state_namespace":"floor.primary","principal_binding_sha256":"' || repeat('b',64) ||
    '","expected_state_sequence":1,"expected_checkpoint_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.primary"}','UTF8')) ||
    '","expected_pending_prepare_sha256":"' || repeat('0',64) ||
    '","evidence_schema":"w2cpay.finality-anchor-prepare-evidence.v2","evidence_sha256":"' ||
    finality_anchor_exact_result_ledger_v2_candidate._sha256(raw) || '","evidence":' || convert_from(raw,'UTF8') || '}', 'UTF8') AS raw
  FROM evidence
), request_digest AS (
  SELECT evidence_raw, raw AS request_raw,
         finality_anchor_exact_result_ledger_v2_candidate._request_digest('prepare', raw) AS digest
  FROM request_value
), artifact AS (
  SELECT convert_to(
    '{"schema":"w2cpay.finality-floor-anchor-prepare.v1","verification_policy_version":1,"witness_set_id":"witness.primary",' ||
    '"current_checkpoint_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.primary"}','UTF8')) || '","current_epoch":41,"current_floor_sha256":"' || repeat('d',64) ||
    '","next_epoch":42,"next_floor_sha256":"' || repeat('e',64) || '","handoff_receipt_sha256":"' || repeat('f',64) ||
    '","operation":"commit-bundle","nonce":"nonce.primary.prepare","issued_at":"2026-08-09T00:00:00.000000Z",' ||
    '"expires_at":"2027-08-09T00:00:00.000000Z","signatures":[{"key_id":"key.a","signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}', 'UTF8') AS raw
), bound AS (
  SELECT d.*, a.raw AS artifact_raw,
         finality_anchor_exact_result_ledger_v2_candidate._sha256(a.raw) AS artifact_digest,
         finality_anchor_exact_result_ledger_v2_candidate._base64url(a.raw) AS artifact_base64
  FROM request_digest d CROSS JOIN artifact a
), response_value AS (
  SELECT *, convert_to(
    '{"schema":"w2cpay.finality-anchor-mutation-response.v2","request_id":"request.primary.prepare","idempotency_key":"idem.primary.prepare",' ||
    '"operation":"prepare","mutation_request_sha256":"' || digest || '","status":"OK",' ||
    '"artifact_type":"w2cpay.finality-floor-anchor-prepare.v1","artifact_sha256":"' || artifact_digest ||
    '","artifact_base64":"' || artifact_base64 || '","witness_state_sequence":2,' ||
    '"current_checkpoint_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.primary"}','UTF8')) || '","pending_prepare_sha256":"' || artifact_digest || '"}', 'UTF8') AS response_raw
  FROM bound
), receipt_value AS (
  SELECT *, convert_to(
    '{"schema":"w2cpay.finality-anchor-signed-result-receipt.v2","verification_policy_version":2,"witness_set_id":"witness.primary",' ||
    '"anchor_trust_store_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"trust.primary"}','UTF8')) || '","anchor_trust_sequence":17,"state_namespace":"floor.primary",' ||
    '"principal_binding_sha256":"' || repeat('b',64) || '","authorization_generation":7,"request_id":"request.primary.prepare",' ||
    '"idempotency_key":"idem.primary.prepare","mutation_operation":"prepare","transition_operation":"commit-bundle",' ||
    '"mutation_request_sha256":"' || digest || '","request_evidence_schema":"w2cpay.finality-anchor-prepare-evidence.v2",' ||
    '"request_evidence_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(evidence_raw) ||
    '","artifact_type":"w2cpay.finality-floor-anchor-prepare.v1","artifact_sha256":"' || artifact_digest ||
    '","before_state_sequence":1,"after_state_sequence":2,"before_current_checkpoint_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.primary"}','UTF8')) ||
    '","before_pending_prepare_sha256":"' || repeat('0',64) || '","before_pending_state_sha256":"' || repeat('0',64) ||
    '","before_pending_transition_operation":"","after_current_checkpoint_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.primary"}','UTF8')) ||
    '","after_pending_prepare_sha256":"' || artifact_digest || '","after_pending_state_sha256":"' || repeat('8',64) ||
    '","after_pending_transition_operation":"commit-bundle","completed_at":"2026-08-09T00:00:01.000000Z",' ||
    '"signatures":[{"key_id":"key.a","signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}', 'UTF8') AS receipt_raw
  FROM response_value
)
INSERT INTO exact_result_fixture
SELECT 'prepare', request_raw, evidence_raw, artifact_raw, response_raw, receipt_raw,
       convert_to(
         '{"schema":"w2cpay.finality-anchor-result-query.v1","state_namespace":"floor.primary",' ||
         '"principal_binding_sha256":"' || repeat('b',64) || '","operation":"prepare","idempotency_key":"idem.primary.prepare",' ||
         '"mutation_request_sha256":"' || digest || '"}', 'UTF8'),
       repeat('8',64), convert_to('{"fixture":"trust.primary"}','UTF8'),
       convert_to('{"fixture":"checkpoint.primary"}','UTF8'), ''::bytea
FROM receipt_value;

SET ROLE w2cpay_fa_exact_v2_principal_a;
DO $test$
DECLARE f record; first_reply finality_anchor_exact_result_ledger_v2_candidate.ledger_reply;
        replay_reply finality_anchor_exact_result_ledger_v2_candidate.ledger_reply;
        conflict_reply finality_anchor_exact_result_ledger_v2_candidate.ledger_reply;
        changed_request bytea; changed_query bytea;
BEGIN
  SELECT * INTO STRICT f FROM pg_temp.exact_result_fixture WHERE fixture_name = 'prepare';
  first_reply := finality_anchor_exact_result_ledger_v2_candidate.commit_prepare(
    f.request_raw, f.evidence_raw, f.artifact_raw, f.response_raw, f.receipt_raw,
    f.historical_trust_store_raw, f.before_checkpoint_raw
  );
  IF first_reply.http_status IS DISTINCT FROM 200 OR first_reply.outcome IS DISTINCT FROM 'COMPLETED' OR
     first_reply.response_raw IS DISTINCT FROM f.response_raw OR first_reply.signed_receipt_raw IS DISTINCT FROM f.receipt_raw THEN
    RAISE EXCEPTION 'first Prepare completion mismatch';
  END IF;
  replay_reply := finality_anchor_exact_result_ledger_v2_candidate.commit_prepare(
    f.request_raw, f.evidence_raw, f.artifact_raw || decode('00','hex'), f.response_raw, f.receipt_raw,
    f.historical_trust_store_raw, f.before_checkpoint_raw
  );
  IF replay_reply.http_status IS DISTINCT FROM 200 OR replay_reply.outcome IS DISTINCT FROM 'EXACT_REPLAY' OR
     replay_reply.response_raw IS DISTINCT FROM first_reply.response_raw OR
     replay_reply.signed_receipt_raw IS DISTINCT FROM first_reply.signed_receipt_raw THEN
    RAISE EXCEPTION 'byte-identical Prepare replay mismatch';
  END IF;
  changed_request := convert_to(replace(convert_from(f.request_raw,'UTF8'),
    '"expected_state_sequence":1', '"expected_state_sequence":9'), 'UTF8');
  conflict_reply := finality_anchor_exact_result_ledger_v2_candidate.commit_prepare(
    changed_request, f.evidence_raw, f.artifact_raw, f.response_raw, f.receipt_raw,
    f.historical_trust_store_raw, f.before_checkpoint_raw
  );
  IF conflict_reply.http_status IS DISTINCT FROM 409 OR conflict_reply.outcome IS DISTINCT FROM 'CONFLICT' THEN
    RAISE EXCEPTION 'same key/different request did not conflict';
  END IF;
  changed_query := convert_to(replace(convert_from(f.query_raw,'UTF8'),
    convert_from(f.query_raw,'UTF8')::jsonb ->> 'mutation_request_sha256', repeat('7',64)), 'UTF8');
  conflict_reply := finality_anchor_exact_result_ledger_v2_candidate.resolve_exact(changed_query);
  IF conflict_reply.http_status IS DISTINCT FROM 409 THEN
    RAISE EXCEPTION 'Resolve request digest collision did not return 409';
  END IF;
END
$test$;
RESET ROLE;

-- Build Finalize only after the Prepare digest has been fixed in the exact row.
WITH prepare_fixture AS (
  SELECT *, finality_anchor_exact_result_ledger_v2_candidate._sha256(artifact_raw) AS prepare_digest
  FROM exact_result_fixture WHERE fixture_name = 'prepare'
), evidence AS (
  SELECT p.*, convert_to(
    '{"schema":"w2cpay.finality-anchor-finalize-evidence.v2","expected_prepare_sha256":"' || prepare_digest ||
    '","pending_state_sha256":"' || repeat('8',64) || '","next_epoch":42,"next_floor_sha256":"' || repeat('e',64) || '"}', 'UTF8') AS finalize_evidence
  FROM prepare_fixture p
), request_value AS (
  SELECT *, convert_to(
    '{"schema":"w2cpay.finality-anchor-mutation-request.v2","request_id":"request.primary.finalize","idempotency_key":"idem.primary.finalize",' ||
    '"operation":"finalize","state_namespace":"floor.primary","principal_binding_sha256":"' || repeat('b',64) ||
    '","expected_state_sequence":2,"expected_checkpoint_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.primary"}','UTF8')) ||
    '","expected_pending_prepare_sha256":"' || prepare_digest ||
    '","evidence_schema":"w2cpay.finality-anchor-finalize-evidence.v2","evidence_sha256":"' ||
    finality_anchor_exact_result_ledger_v2_candidate._sha256(finalize_evidence) || '","evidence":' ||
    convert_from(finalize_evidence,'UTF8') || '}', 'UTF8') AS finalize_request
  FROM evidence
), request_digest AS (
  SELECT *, finality_anchor_exact_result_ledger_v2_candidate._request_digest('finalize', finalize_request) AS finalize_digest
  FROM request_value
), artifact AS (
  SELECT r.*, convert_to(
    '{"schema":"w2cpay.finality-floor-anchor-checkpoint.v1","verification_policy_version":1,"witness_set_id":"witness.primary",' ||
    '"epoch":42,"floor_sha256":"' || repeat('e',64) || '","previous_checkpoint_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.primary"}','UTF8')) ||
    '","prepare_sha256":"' || prepare_digest || '","issued_at":"2026-08-09T00:00:02.000000Z",' ||
    '"expires_at":"2027-08-09T00:00:02.000000Z","signatures":[{"key_id":"key.a","signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}', 'UTF8') AS finalize_artifact
  FROM request_digest r
), bound AS (
  SELECT *, finality_anchor_exact_result_ledger_v2_candidate._sha256(finalize_artifact) AS checkpoint_digest,
         finality_anchor_exact_result_ledger_v2_candidate._base64url(finalize_artifact) AS checkpoint_base64
  FROM artifact
), response_value AS (
  SELECT *, convert_to(
    '{"schema":"w2cpay.finality-anchor-mutation-response.v2","request_id":"request.primary.finalize","idempotency_key":"idem.primary.finalize",' ||
    '"operation":"finalize","mutation_request_sha256":"' || finalize_digest || '","status":"OK",' ||
    '"artifact_type":"w2cpay.finality-floor-anchor-checkpoint.v1","artifact_sha256":"' || checkpoint_digest ||
    '","artifact_base64":"' || checkpoint_base64 || '","witness_state_sequence":3,' ||
    '"current_checkpoint_sha256":"' || checkpoint_digest || '","pending_prepare_sha256":"' || repeat('0',64) || '"}', 'UTF8') AS finalize_response
  FROM bound
), receipt_value AS (
  SELECT *, convert_to(
    '{"schema":"w2cpay.finality-anchor-signed-result-receipt.v2","verification_policy_version":2,"witness_set_id":"witness.primary",' ||
    '"anchor_trust_store_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"trust.primary"}','UTF8')) || '","anchor_trust_sequence":17,"state_namespace":"floor.primary",' ||
    '"principal_binding_sha256":"' || repeat('b',64) || '","authorization_generation":7,"request_id":"request.primary.finalize",' ||
    '"idempotency_key":"idem.primary.finalize","mutation_operation":"finalize","transition_operation":"commit-bundle",' ||
    '"mutation_request_sha256":"' || finalize_digest || '","request_evidence_schema":"w2cpay.finality-anchor-finalize-evidence.v2",' ||
    '"request_evidence_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(finalize_evidence) ||
    '","artifact_type":"w2cpay.finality-floor-anchor-checkpoint.v1","artifact_sha256":"' || checkpoint_digest ||
    '","before_state_sequence":2,"after_state_sequence":3,"before_current_checkpoint_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.primary"}','UTF8')) ||
    '","before_pending_prepare_sha256":"' || prepare_digest || '","before_pending_state_sha256":"' || repeat('8',64) ||
    '","before_pending_transition_operation":"commit-bundle","after_current_checkpoint_sha256":"' || checkpoint_digest ||
    '","after_pending_prepare_sha256":"' || repeat('0',64) || '","after_pending_state_sha256":"' || repeat('0',64) ||
    '","after_pending_transition_operation":"","completed_at":"2026-08-09T00:00:03.000000Z",' ||
    '"signatures":[{"key_id":"key.a","signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}', 'UTF8') AS finalize_receipt
  FROM response_value
)
INSERT INTO exact_result_fixture
SELECT 'finalize', finalize_request, finalize_evidence, finalize_artifact,
       finalize_response, finalize_receipt,
       convert_to(
         '{"schema":"w2cpay.finality-anchor-result-query.v1","state_namespace":"floor.primary",' ||
         '"principal_binding_sha256":"' || repeat('b',64) || '","operation":"finalize","idempotency_key":"idem.primary.finalize",' ||
         '"mutation_request_sha256":"' || finalize_digest || '"}', 'UTF8'),
       repeat('0',64), convert_to('{"fixture":"trust.primary"}','UTF8'),
       convert_to('{"fixture":"checkpoint.primary"}','UTF8'), artifact_raw
FROM receipt_value;

-- Exercise Finalize evidence.next_epoch and Checkpoint epoch independently.
-- Every bundle is otherwise internally rebound so rejection cannot be caused
-- by a stale request/artifact digest. The MaxInt64 bundle is committed only
-- inside a transaction that is rolled back before the normal fixture runs.
CREATE TEMPORARY TABLE exact_epoch_fixture (
  case_name text PRIMARY KEY,
  should_succeed boolean NOT NULL,
  request_raw bytea NOT NULL,
  evidence_raw bytea NOT NULL,
  artifact_raw bytea NOT NULL,
  response_raw bytea NOT NULL,
  receipt_raw bytea NOT NULL,
  historical_trust_store_raw bytea NOT NULL,
  before_checkpoint_raw bytea NOT NULL,
  before_prepare_raw bytea NOT NULL
);

DO $build_epoch_fixtures$
DECLARE
  fixture record;
  epoch_case record;
  evidence_json jsonb;
  request_json jsonb;
  artifact_json jsonb;
  response_json jsonb;
  receipt_json jsonb;
  evidence_raw_value bytea;
  request_raw_value bytea;
  artifact_raw_value bytea;
  response_raw_value bytea;
  receipt_raw_value bytea;
  request_digest_value text;
  evidence_digest_value text;
  artifact_digest_value text;
  request_id_value text;
  key_value text;
BEGIN
  SELECT * INTO STRICT fixture
    FROM pg_temp.exact_result_fixture
   WHERE fixture_name='finalize';

  FOR epoch_case IN
    SELECT * FROM (VALUES
      ('evidence_neg1',      'evidence',   '-1'::jsonb,                  false),
      ('evidence_one',       'evidence',   '1'::jsonb,                   false),
      ('evidence_fraction',  'evidence',   '1.5'::jsonb,                 false),
      ('evidence_overflow',  'evidence',   '9223372036854775808'::jsonb, false),
      ('checkpoint_neg1',    'checkpoint', '-1'::jsonb,                  false),
      ('checkpoint_one',     'checkpoint', '1'::jsonb,                   false),
      ('checkpoint_fraction','checkpoint', '1.5'::jsonb,                 false),
      ('checkpoint_overflow','checkpoint', '9223372036854775808'::jsonb, false),
      ('both_maxint64',      'both',       '9223372036854775807'::jsonb, true)
    ) AS cases(case_name,target_field,epoch_value,should_succeed)
  LOOP
    evidence_json := convert_from(fixture.evidence_raw,'UTF8')::jsonb;
    artifact_json := convert_from(fixture.artifact_raw,'UTF8')::jsonb;
    IF epoch_case.target_field IN ('evidence','both') THEN
      evidence_json := pg_catalog.jsonb_set(
        evidence_json,ARRAY['next_epoch'],epoch_case.epoch_value,false);
    END IF;
    IF epoch_case.target_field IN ('checkpoint','both') THEN
      artifact_json := pg_catalog.jsonb_set(
        artifact_json,ARRAY['epoch'],epoch_case.epoch_value,false);
    END IF;

    evidence_raw_value := convert_to(evidence_json::text,'UTF8');
    artifact_raw_value := convert_to(artifact_json::text,'UTF8');
    evidence_digest_value := finality_anchor_exact_result_ledger_v2_candidate._sha256(
      evidence_raw_value);
    artifact_digest_value := finality_anchor_exact_result_ledger_v2_candidate._sha256(
      artifact_raw_value);
    request_id_value := 'request.primary.finalize.epoch.' || epoch_case.case_name;
    key_value := 'idem.primary.finalize.epoch.' || epoch_case.case_name;

    request_json := convert_from(fixture.request_raw,'UTF8')::jsonb;
    request_json := pg_catalog.jsonb_set(
      request_json,ARRAY['request_id'],to_jsonb(request_id_value),false);
    request_json := pg_catalog.jsonb_set(
      request_json,ARRAY['idempotency_key'],to_jsonb(key_value),false);
    request_json := pg_catalog.jsonb_set(
      request_json,ARRAY['evidence_sha256'],to_jsonb(evidence_digest_value),false);
    request_json := pg_catalog.jsonb_set(
      request_json,ARRAY['evidence'],evidence_json,false);
    request_raw_value := convert_to(request_json::text,'UTF8');
    request_digest_value := finality_anchor_exact_result_ledger_v2_candidate._request_digest(
      'finalize',request_raw_value);

    response_json := convert_from(fixture.response_raw,'UTF8')::jsonb;
    response_json := pg_catalog.jsonb_set(
      response_json,ARRAY['request_id'],to_jsonb(request_id_value),false);
    response_json := pg_catalog.jsonb_set(
      response_json,ARRAY['idempotency_key'],to_jsonb(key_value),false);
    response_json := pg_catalog.jsonb_set(
      response_json,ARRAY['mutation_request_sha256'],to_jsonb(request_digest_value),false);
    response_json := pg_catalog.jsonb_set(
      response_json,ARRAY['artifact_sha256'],to_jsonb(artifact_digest_value),false);
    response_json := pg_catalog.jsonb_set(
      response_json,ARRAY['artifact_base64'],
      to_jsonb(finality_anchor_exact_result_ledger_v2_candidate._base64url(artifact_raw_value)),false);
    response_json := pg_catalog.jsonb_set(
      response_json,ARRAY['current_checkpoint_sha256'],to_jsonb(artifact_digest_value),false);
    response_raw_value := convert_to(response_json::text,'UTF8');

    receipt_json := convert_from(fixture.receipt_raw,'UTF8')::jsonb;
    receipt_json := pg_catalog.jsonb_set(
      receipt_json,ARRAY['request_id'],to_jsonb(request_id_value),false);
    receipt_json := pg_catalog.jsonb_set(
      receipt_json,ARRAY['idempotency_key'],to_jsonb(key_value),false);
    receipt_json := pg_catalog.jsonb_set(
      receipt_json,ARRAY['mutation_request_sha256'],to_jsonb(request_digest_value),false);
    receipt_json := pg_catalog.jsonb_set(
      receipt_json,ARRAY['request_evidence_sha256'],to_jsonb(evidence_digest_value),false);
    receipt_json := pg_catalog.jsonb_set(
      receipt_json,ARRAY['artifact_sha256'],to_jsonb(artifact_digest_value),false);
    receipt_json := pg_catalog.jsonb_set(
      receipt_json,ARRAY['after_current_checkpoint_sha256'],to_jsonb(artifact_digest_value),false);
    receipt_raw_value := convert_to(receipt_json::text,'UTF8');

    INSERT INTO pg_temp.exact_epoch_fixture(
      case_name,should_succeed,request_raw,evidence_raw,artifact_raw,response_raw,receipt_raw,
      historical_trust_store_raw,before_checkpoint_raw,before_prepare_raw
    ) VALUES (
      epoch_case.case_name,epoch_case.should_succeed,request_raw_value,evidence_raw_value,
      artifact_raw_value,response_raw_value,receipt_raw_value,
      fixture.historical_trust_store_raw,fixture.before_checkpoint_raw,fixture.before_prepare_raw
    );
  END LOOP;
END
$build_epoch_fixtures$;

GRANT SELECT ON exact_epoch_fixture TO w2cpay_fa_exact_v2_principal_a;

CREATE TEMPORARY TABLE exact_epoch_baseline AS
SELECT
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys) AS slot_count,
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.atomic_results) AS result_count,
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions) AS state_count,
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.transition_log) AS transition_count,
  (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.current_result_verifications) AS verification_count,
  (SELECT max(state_sequence) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions
    WHERE state_namespace='floor.primary') AS primary_head,
  (SELECT last_value FROM finality_anchor_exact_result_ledger_v2_candidate.result_id_seq) AS sequence_last,
  (SELECT is_called FROM finality_anchor_exact_result_ledger_v2_candidate.result_id_seq) AS sequence_called;

BEGIN ISOLATION LEVEL READ COMMITTED;
SET ROLE w2cpay_fa_exact_v2_principal_a;
DO $invalid_epoch_bounds$
DECLARE
  fixture record;
  denied boolean;
BEGIN
  FOR fixture IN
    SELECT * FROM pg_temp.exact_epoch_fixture
     WHERE NOT should_succeed
     ORDER BY case_name
  LOOP
    denied := false;
    BEGIN
      PERFORM finality_anchor_exact_result_ledger_v2_candidate.commit_finalize(
        fixture.request_raw,fixture.evidence_raw,fixture.artifact_raw,
        fixture.response_raw,fixture.receipt_raw,fixture.historical_trust_store_raw,
        fixture.before_checkpoint_raw,fixture.before_prepare_raw);
    EXCEPTION WHEN invalid_parameter_value THEN
      denied := true;
    END;
    IF NOT denied THEN
      RAISE EXCEPTION 'invalid Finalize epoch case % was not rejected', fixture.case_name;
    END IF;
  END LOOP;
END
$invalid_epoch_bounds$;
RESET ROLE;
DO $invalid_epoch_side_effects$
DECLARE baseline record;
BEGIN
  SELECT * INTO STRICT baseline FROM pg_temp.exact_epoch_baseline;
  IF (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys)
       IS DISTINCT FROM baseline.slot_count OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.atomic_results)
       IS DISTINCT FROM baseline.result_count OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions)
       IS DISTINCT FROM baseline.state_count OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.transition_log)
       IS DISTINCT FROM baseline.transition_count OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.current_result_verifications)
       IS DISTINCT FROM baseline.verification_count OR
     (SELECT max(state_sequence) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions
       WHERE state_namespace='floor.primary') IS DISTINCT FROM baseline.primary_head OR
     EXISTS (
       SELECT 1 FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys
        WHERE idempotency_key LIKE 'idem.primary.finalize.epoch.%'
     ) THEN
    RAISE EXCEPTION 'invalid Finalize epoch cases left persistent ledger side effects';
  END IF;
END
$invalid_epoch_side_effects$;
ROLLBACK;

BEGIN ISOLATION LEVEL READ COMMITTED;
SET ROLE w2cpay_fa_exact_v2_principal_a;
DO $max_epoch_bound$
DECLARE
  fixture record;
  reply finality_anchor_exact_result_ledger_v2_candidate.ledger_reply;
BEGIN
  SELECT * INTO STRICT fixture FROM pg_temp.exact_epoch_fixture
   WHERE case_name='both_maxint64' AND should_succeed;
  reply := finality_anchor_exact_result_ledger_v2_candidate.commit_finalize(
    fixture.request_raw,fixture.evidence_raw,fixture.artifact_raw,
    fixture.response_raw,fixture.receipt_raw,fixture.historical_trust_store_raw,
    fixture.before_checkpoint_raw,fixture.before_prepare_raw);
  IF reply.http_status IS DISTINCT FROM 200 OR reply.outcome IS DISTINCT FROM 'COMPLETED' OR
     reply.response_raw IS DISTINCT FROM fixture.response_raw OR
     reply.signed_receipt_raw IS DISTINCT FROM fixture.receipt_raw THEN
    RAISE EXCEPTION 'Finalize MaxInt64 epoch boundary did not complete exactly';
  END IF;
END
$max_epoch_bound$;
RESET ROLE;
DO $max_epoch_side_effects$
DECLARE baseline record;
BEGIN
  SELECT * INTO STRICT baseline FROM pg_temp.exact_epoch_baseline;
  IF (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys)
       IS DISTINCT FROM baseline.slot_count + 1 OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.atomic_results)
       IS DISTINCT FROM baseline.result_count + 1 OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions)
       IS DISTINCT FROM baseline.state_count + 1 OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.transition_log)
       IS DISTINCT FROM baseline.transition_count + 1 OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.current_result_verifications)
       IS DISTINCT FROM baseline.verification_count + 1 OR
     (SELECT max(state_sequence) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions
       WHERE state_namespace='floor.primary') IS DISTINCT FROM baseline.primary_head + 1 OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys
       WHERE idempotency_key='idem.primary.finalize.epoch.both_maxint64') IS DISTINCT FROM 1 THEN
    RAISE EXCEPTION 'Finalize MaxInt64 boundary did not produce one atomic transition';
  END IF;
END
$max_epoch_side_effects$;
ROLLBACK;

-- Sequence allocation is deliberately nontransactional in PostgreSQL. Restore
-- the single-session test baseline after all rolled-back boundary probes so the
-- contract itself is observationally side-effect free.
SELECT pg_catalog.setval(
  'finality_anchor_exact_result_ledger_v2_candidate.result_id_seq'::regclass,
  sequence_last,sequence_called)
FROM exact_epoch_baseline;
DO $epoch_rollback_side_effects$
DECLARE baseline record;
BEGIN
  SELECT * INTO STRICT baseline FROM pg_temp.exact_epoch_baseline;
  IF (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys)
       IS DISTINCT FROM baseline.slot_count OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.atomic_results)
       IS DISTINCT FROM baseline.result_count OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions)
       IS DISTINCT FROM baseline.state_count OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.transition_log)
       IS DISTINCT FROM baseline.transition_count OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.current_result_verifications)
       IS DISTINCT FROM baseline.verification_count OR
     (SELECT max(state_sequence) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions
       WHERE state_namespace='floor.primary') IS DISTINCT FROM baseline.primary_head OR
     (SELECT last_value FROM finality_anchor_exact_result_ledger_v2_candidate.result_id_seq)
       IS DISTINCT FROM baseline.sequence_last OR
     (SELECT is_called FROM finality_anchor_exact_result_ledger_v2_candidate.result_id_seq)
       IS DISTINCT FROM baseline.sequence_called OR
     EXISTS (
       SELECT 1 FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys
        WHERE idempotency_key LIKE 'idem.primary.finalize.epoch.%'
     ) THEN
    RAISE EXCEPTION 'rolled-back Finalize epoch boundary probes left side effects';
  END IF;
END
$epoch_rollback_side_effects$;

SET ROLE w2cpay_fa_exact_v2_principal_a;
DO $test$
DECLARE f record; completed finality_anchor_exact_result_ledger_v2_candidate.ledger_reply;
        replayed finality_anchor_exact_result_ledger_v2_candidate.ledger_reply;
BEGIN
  SELECT * INTO STRICT f FROM pg_temp.exact_result_fixture WHERE fixture_name = 'finalize';
  completed := finality_anchor_exact_result_ledger_v2_candidate.commit_finalize(
    f.request_raw, f.evidence_raw, f.artifact_raw, f.response_raw, f.receipt_raw,
    f.historical_trust_store_raw, f.before_checkpoint_raw, f.before_prepare_raw
  );
  replayed := finality_anchor_exact_result_ledger_v2_candidate.resolve_exact(f.query_raw);
  IF completed.http_status IS DISTINCT FROM 200 OR completed.outcome IS DISTINCT FROM 'COMPLETED' OR
     replayed.http_status IS DISTINCT FROM 200 OR replayed.outcome IS DISTINCT FROM 'EXACT_REPLAY' OR
     completed.response_raw IS DISTINCT FROM replayed.response_raw OR
     completed.signed_receipt_raw IS DISTINCT FROM replayed.signed_receipt_raw THEN
    RAISE EXCEPTION 'Finalize exact result/replay mismatch';
  END IF;
END
$test$;
RESET ROLE;

-- A trust-policy advance invalidates the mutation-time verification row. Raw
-- digest integrity alone must not return 200; an independently protected
-- verifier role must re-run the historical chain and record a proof bound to
-- the newly locked policy generation/floor.
UPDATE finality_anchor_exact_result_ledger_v2_candidate.trust_policies
   SET policy_generation=4, policy_floor_sha256=repeat('5',64), updated_at=clock_timestamp()
 WHERE state_namespace='floor.primary';
SET ROLE w2cpay_fa_exact_v2_principal_a;
DO $test$
DECLARE f record; denied boolean := false;
BEGIN
  SELECT * INTO STRICT f FROM pg_temp.exact_result_fixture WHERE fixture_name='finalize';
  BEGIN
    PERFORM finality_anchor_exact_result_ledger_v2_candidate.resolve_exact(f.query_raw);
  EXCEPTION WHEN insufficient_privilege THEN denied := true;
  END;
  IF NOT denied THEN RAISE EXCEPTION 'policy advance replayed without current-policy verification'; END IF;
END
$test$;
RESET ROLE;

CREATE TEMPORARY TABLE exact_result_reverification_fixture(query_raw bytea NOT NULL, proof_raw bytea NOT NULL);
INSERT INTO exact_result_reverification_fixture
SELECT fixture.query_raw,
       convert_to(
         '{"schema":"w2cpay.finality-anchor-current-policy-verification.v1","result_id":' || result.result_id::text ||
         ',"state_namespace":"floor.primary","principal_binding_sha256":"' || slot.principal_binding_sha256 ||
         '","mutation_request_sha256":"' || result.mutation_request_sha256 ||
         '","mutation_response_sha256":"' || result.mutation_response_sha256 ||
         '","signed_receipt_sha256":"' || result.signed_receipt_sha256 ||
         '","policy_generation":4,"policy_floor_sha256":"' || repeat('5',64) ||
         '","minimum_anchor_trust_sequence":17}', 'UTF8')
  FROM exact_result_fixture fixture
  JOIN finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys slot
    ON slot.idempotency_key='idem.primary.finalize' AND slot.principal_id='principal.primary'
  JOIN finality_anchor_exact_result_ledger_v2_candidate.atomic_results result
    ON result.result_id=slot.result_id
 WHERE fixture.fixture_name='finalize';
GRANT SELECT ON exact_result_reverification_fixture TO w2cpay_fa_exact_v2_verifier_primary;
SET ROLE w2cpay_fa_exact_v2_verifier_primary;
DO $test$
DECLARE f record; inputs finality_anchor_exact_result_ledger_v2_candidate.verifier_inputs; proof_digest text;
BEGIN
  SELECT * INTO STRICT f FROM pg_temp.exact_result_reverification_fixture;
  inputs := finality_anchor_exact_result_ledger_v2_candidate.load_verifier_inputs(f.query_raw);
  IF inputs.policy_generation IS DISTINCT FROM 4 OR inputs.policy_floor_sha256 IS DISTINCT FROM repeat('5',64) OR
     octet_length(inputs.historical_trust_store_raw) < 2 OR octet_length(inputs.before_checkpoint_raw) < 2 OR
     octet_length(inputs.before_prepare_raw) < 2 THEN
    RAISE EXCEPTION 'protected verifier input chain is incomplete';
  END IF;
  proof_digest := finality_anchor_exact_result_ledger_v2_candidate.record_current_verification(f.query_raw,f.proof_raw);
  IF proof_digest IS DISTINCT FROM encode(sha256(f.proof_raw),'hex') THEN
    RAISE EXCEPTION 'current-policy verification proof digest mismatch';
  END IF;
END
$test$;
RESET ROLE;
SET ROLE w2cpay_fa_exact_v2_principal_a;
DO $test$
DECLARE f record; reply finality_anchor_exact_result_ledger_v2_candidate.ledger_reply;
BEGIN
  SELECT * INTO STRICT f FROM pg_temp.exact_result_fixture WHERE fixture_name='finalize';
  reply := finality_anchor_exact_result_ledger_v2_candidate.resolve_exact(f.query_raw);
  IF reply.http_status IS DISTINCT FROM 200 OR reply.response_raw IS DISTINCT FROM f.response_raw THEN
    RAISE EXCEPTION 'current-policy reverified exact result did not replay';
  END IF;
END
$test$;
RESET ROLE;

UPDATE finality_anchor_exact_result_ledger_v2_candidate.principal_authorizations
   SET authorization_generation=8
 WHERE actor_role='w2cpay_fa_exact_v2_principal_a';
ALTER TABLE finality_anchor_exact_result_ledger_v2_candidate.principal_authorizations
  DISABLE TRIGGER guard_authorization_update;
UPDATE finality_anchor_exact_result_ledger_v2_candidate.principal_authorizations
   SET authorization_generation=6
 WHERE actor_role='w2cpay_fa_exact_v2_principal_a';
ALTER TABLE finality_anchor_exact_result_ledger_v2_candidate.principal_authorizations
  ENABLE TRIGGER guard_authorization_update;
SET ROLE w2cpay_fa_exact_v2_principal_a;
DO $test$
DECLARE f record; denied boolean := false;
BEGIN
  SELECT * INTO STRICT f FROM pg_temp.exact_result_fixture WHERE fixture_name='finalize';
  BEGIN
    PERFORM finality_anchor_exact_result_ledger_v2_candidate.resolve_exact(f.query_raw);
  EXCEPTION WHEN insufficient_privilege THEN denied := true;
  END;
  IF NOT denied THEN RAISE EXCEPTION 'restored authorization generation below result floor replayed'; END IF;
END
$test$;
RESET ROLE;
UPDATE finality_anchor_exact_result_ledger_v2_candidate.principal_authorizations
   SET authorization_generation=8
 WHERE actor_role='w2cpay_fa_exact_v2_principal_a';
DO $test$
DECLARE denied boolean := false;
BEGIN
  BEGIN
    UPDATE finality_anchor_exact_result_ledger_v2_candidate.principal_authorizations
       SET authorization_generation=7
     WHERE actor_role='w2cpay_fa_exact_v2_principal_a';
  EXCEPTION WHEN object_not_in_prerequisite_state THEN denied := true;
  END;
  IF NOT denied THEN RAISE EXCEPTION 'authorization generation rollback trigger failed'; END IF;
END
$test$;

DO $assertions$
BEGIN
  IF (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys
       WHERE principal_id='principal.primary') IS DISTINCT FROM 2 OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.atomic_results
       WHERE principal_id='principal.primary') IS DISTINCT FROM 2 OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.transition_log
       WHERE principal_id='principal.primary') IS DISTINCT FROM 2 OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.state_versions
       WHERE state_namespace='floor.primary') IS DISTINCT FROM 3 OR
     (SELECT count(*) FROM finality_anchor_exact_result_ledger_v2_candidate.current_result_verifications
       WHERE state_namespace='floor.primary') IS DISTINCT FROM 3 THEN
    RAISE EXCEPTION 'atomic row-count invariant failed';
  END IF;
END
$assertions$;

SET ROLE w2cpay_fa_exact_v2_principal_a;
DO $test$
DECLARE stale_request bytea; f record; failed boolean := false;
BEGIN
  SELECT * INTO STRICT f FROM pg_temp.exact_result_fixture WHERE fixture_name='prepare';
  stale_request := convert_to(replace(convert_from(f.request_raw,'UTF8'),
    'idem.primary.prepare', 'idem.stale.prepare'), 'UTF8');
  BEGIN
    PERFORM finality_anchor_exact_result_ledger_v2_candidate.commit_prepare(
      stale_request, f.evidence_raw, f.artifact_raw, f.response_raw, f.receipt_raw,
      f.historical_trust_store_raw, f.before_checkpoint_raw
    );
  EXCEPTION WHEN serialization_failure THEN failed := true;
  END;
  IF NOT failed THEN RAISE EXCEPTION 'stale state CAS was not rejected'; END IF;
END
$test$;
RESET ROLE;
DO $assertions$
BEGIN
  IF EXISTS (
    SELECT 1 FROM finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys
     WHERE principal_id='principal.primary' AND idempotency_key='idem.stale.prepare'
  ) THEN
    RAISE EXCEPTION 'CAS failure left a reserved idempotency slot';
  END IF;
END
$assertions$;

SET ROLE w2cpay_fa_exact_v2_principal_b;
DO $test$
DECLARE f record; reply finality_anchor_exact_result_ledger_v2_candidate.ledger_reply;
BEGIN
  SELECT * INTO STRICT f FROM pg_temp.exact_result_fixture WHERE fixture_name='prepare';
  reply := finality_anchor_exact_result_ledger_v2_candidate.resolve_exact(
    convert_to(replace(replace(convert_from(f.query_raw,'UTF8'), 'floor.primary', 'floor.secondary'),
      repeat('b',64), repeat('c',64)), 'UTF8')
  );
  IF reply.http_status IS DISTINCT FROM 404 THEN
    RAISE EXCEPTION 'principal-scoped Resolve did not return authoritative 404';
  END IF;
END
$test$;
RESET ROLE;

SET ROLE w2cpay_fa_exact_v2_principal_a;
DO $test$
DECLARE f record; reply finality_anchor_exact_result_ledger_v2_candidate.ledger_reply;
BEGIN
  SELECT * INTO STRICT f FROM pg_temp.exact_result_fixture WHERE fixture_name='prepare';
  reply := finality_anchor_exact_result_ledger_v2_candidate.tombstone_exact(
    f.query_raw, repeat('6',64)::finality_anchor_exact_result_ledger_v2_candidate.nonzero_digest64
  );
  IF reply.http_status IS DISTINCT FROM 410 OR reply.outcome IS DISTINCT FROM 'TOMBSTONED' THEN
    RAISE EXCEPTION 'tombstone operation mismatch';
  END IF;
  reply := finality_anchor_exact_result_ledger_v2_candidate.resolve_exact(f.query_raw);
  IF reply.http_status IS DISTINCT FROM 410 OR reply.outcome IS DISTINCT FROM 'GONE' THEN
    RAISE EXCEPTION 'tombstoned Resolve did not return 410';
  END IF;
  reply := finality_anchor_exact_result_ledger_v2_candidate.commit_prepare(
    f.request_raw, f.evidence_raw, f.artifact_raw, f.response_raw, f.receipt_raw,
    f.historical_trust_store_raw, f.before_checkpoint_raw
  );
  IF reply.http_status IS DISTINCT FROM 410 THEN
    RAISE EXCEPTION 'tombstoned idempotency key was reusable';
  END IF;
END
$test$;
RESET ROLE;

DO $catalog$
DECLARE denied boolean := false;
BEGIN
  IF has_table_privilege('w2cpay_fa_exact_v2_mutator',
       'finality_anchor_exact_result_ledger_v2_candidate.atomic_results','SELECT') OR
     has_table_privilege('w2cpay_fa_exact_v2_resolver',
       'finality_anchor_exact_result_ledger_v2_candidate.idempotency_keys','SELECT') OR
     has_sequence_privilege('w2cpay_fa_exact_v2_mutator',
       'finality_anchor_exact_result_ledger_v2_candidate.result_id_seq','USAGE') OR
     has_database_privilege('w2cpay_fa_exact_v2_mutator',current_database(),'TEMPORARY') OR
     has_database_privilege('w2cpay_fa_exact_v2_resolver',current_database(),'TEMPORARY') OR
     has_database_privilege('w2cpay_fa_exact_v2_verifier',current_database(),'TEMPORARY') OR
     EXISTS (
       SELECT 1 FROM pg_catalog.pg_database database_value,
            LATERAL aclexplode(coalesce(database_value.datacl,acldefault('d',database_value.datdba))) acl
        WHERE database_value.datname=current_database() AND acl.grantee=0
          AND acl.privilege_type='TEMPORARY'
     ) OR
     EXISTS (
       SELECT 1
         FROM pg_catalog.pg_proc p
         CROSS JOIN LATERAL pg_catalog.aclexplode(
           coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))) acl
        WHERE p.pronamespace='finality_anchor_exact_result_ledger_v2_candidate'::regnamespace
          AND acl.grantee=0
          AND acl.privilege_type='EXECUTE'
     ) THEN
    RAISE EXCEPTION 'least-privilege grant invariant failed';
  END IF;
  IF EXISTS (
       SELECT 1 FROM pg_catalog.pg_proc p
        WHERE p.pronamespace='finality_anchor_exact_result_ledger_v2_candidate'::regnamespace
          AND p.proowner IS DISTINCT FROM 'w2cpay_fa_exact_v2_owner'::regrole
     ) OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_proc p
        WHERE p.oid='finality_anchor_exact_result_ledger_v2_candidate._jsonb_object_key_count(jsonb)'::regprocedure
          AND p.proowner='w2cpay_fa_exact_v2_owner'::regrole
          AND p.proconfig @> ARRAY['search_path=pg_catalog']::text[]
     ) THEN
    RAISE EXCEPTION 'candidate function owner/fixed-search-path invariant failed';
  END IF;
  IF EXISTS (
    WITH runtime_roles(role_name) AS (
      VALUES ('w2cpay_fa_exact_v2_mutator'::name),
             ('w2cpay_fa_exact_v2_resolver'::name),
             ('w2cpay_fa_exact_v2_archiver'::name),
             ('w2cpay_fa_exact_v2_verifier'::name)
    ), expected_grants(role_name,function_oid) AS (
      VALUES
        ('w2cpay_fa_exact_v2_mutator'::name,
         'finality_anchor_exact_result_ledger_v2_candidate.commit_prepare(bytea,bytea,bytea,bytea,bytea,bytea,bytea)'::regprocedure),
        ('w2cpay_fa_exact_v2_mutator'::name,
         'finality_anchor_exact_result_ledger_v2_candidate.commit_finalize(bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea)'::regprocedure),
        ('w2cpay_fa_exact_v2_resolver'::name,
         'finality_anchor_exact_result_ledger_v2_candidate.resolve_exact(bytea)'::regprocedure),
        ('w2cpay_fa_exact_v2_archiver'::name,
         'finality_anchor_exact_result_ledger_v2_candidate.tombstone_exact(bytea,finality_anchor_exact_result_ledger_v2_candidate.nonzero_digest64)'::regprocedure),
        ('w2cpay_fa_exact_v2_verifier'::name,
         'finality_anchor_exact_result_ledger_v2_candidate.load_verifier_inputs(bytea)'::regprocedure),
        ('w2cpay_fa_exact_v2_verifier'::name,
         'finality_anchor_exact_result_ledger_v2_candidate.record_current_verification(bytea,bytea)'::regprocedure)
    )
    SELECT 1
      FROM runtime_roles runtime_role
      CROSS JOIN pg_catalog.pg_proc candidate_function
     WHERE candidate_function.pronamespace=
           'finality_anchor_exact_result_ledger_v2_candidate'::regnamespace
       AND pg_catalog.has_function_privilege(
             runtime_role.role_name,candidate_function.oid,'EXECUTE')
           IS DISTINCT FROM EXISTS (
             SELECT 1 FROM expected_grants expected_grant
              WHERE expected_grant.role_name=runtime_role.role_name
                AND expected_grant.function_oid=candidate_function.oid)
  ) THEN
    RAISE EXCEPTION 'runtime role function grant enumeration mismatch';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE rolname IN ('w2cpay_fa_exact_v2_owner','w2cpay_fa_exact_v2_mutator',
       'w2cpay_fa_exact_v2_resolver','w2cpay_fa_exact_v2_archiver','w2cpay_fa_exact_v2_verifier')
       AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION 'candidate service roles are not least-privilege NOLOGIN roles';
  END IF;
  BEGIN
    UPDATE finality_anchor_exact_result_ledger_v2_candidate.atomic_results
       SET committed_at=committed_at WHERE result_id=(SELECT min(result_id)
       FROM finality_anchor_exact_result_ledger_v2_candidate.atomic_results);
  EXCEPTION WHEN object_not_in_prerequisite_state THEN denied := true;
  END;
  IF NOT denied THEN RAISE EXCEPTION 'immutable update trigger did not reject mutation'; END IF;
  IF (SELECT count(*) FROM pg_catalog.pg_constraint
       WHERE connamespace='finality_anchor_exact_result_ledger_v2_candidate'::regnamespace
         AND condeferrable AND condeferred) < 4 THEN
    RAISE EXCEPTION 'deferred all-or-nothing constraint cycle is incomplete';
  END IF;
  IF (SELECT count(*) FROM pg_catalog.pg_trigger t
       JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
       WHERE c.relnamespace='finality_anchor_exact_result_ledger_v2_candidate'::regnamespace
         AND NOT t.tgisinternal) < 9 THEN
    RAISE EXCEPTION 'immutable/integrity triggers are incomplete';
  END IF;
  IF finality_anchor_exact_result_ledger_v2_candidate._positive_bigint(
       '{"value":9223372036854775807}'::jsonb, 'value') IS DISTINCT FROM 9223372036854775807::bigint THEN
    RAISE EXCEPTION 'MaxInt64 was not accepted exactly';
  END IF;
  IF finality_anchor_exact_result_ledger_v2_candidate._jsonb_object_key_count(
       '{"one":1,"two":2}'::jsonb) IS DISTINCT FROM 2::bigint THEN
    RAISE EXCEPTION 'PG16 JSON object key-count helper returned the wrong result';
  END IF;
  denied := false;
  BEGIN
    PERFORM finality_anchor_exact_result_ledger_v2_candidate._jsonb_object_key_count(
      '[]'::jsonb);
  EXCEPTION WHEN invalid_parameter_value THEN denied := true;
  END;
  IF NOT denied THEN RAISE EXCEPTION 'non-object JSON bypassed exact-key validation'; END IF;
  denied := false;
  BEGIN
    PERFORM finality_anchor_exact_result_ledger_v2_candidate._jsonb_object_key_count(
      NULL::jsonb);
  EXCEPTION WHEN invalid_parameter_value THEN denied := true;
  END;
  IF NOT denied THEN RAISE EXCEPTION 'NULL JSON bypassed exact-key validation'; END IF;
  denied := false;
  BEGIN
    PERFORM finality_anchor_exact_result_ledger_v2_candidate._positive_bigint(
      '{"value":9223372036854775808}'::jsonb, 'value');
  EXCEPTION WHEN invalid_parameter_value THEN denied := true;
  END;
  IF NOT denied THEN RAISE EXCEPTION 'MaxInt64+1 was not rejected'; END IF;
  denied := false;
  BEGIN
    UPDATE finality_anchor_exact_result_ledger_v2_candidate.trust_policies
       SET policy_generation=3, policy_floor_sha256=repeat('7',64)
     WHERE state_namespace='floor.primary';
  EXCEPTION WHEN object_not_in_prerequisite_state THEN denied := true;
  END;
  IF NOT denied THEN RAISE EXCEPTION 'trust policy generation rollback trigger failed'; END IF;
END
$catalog$;

SET ROLE w2cpay_fa_exact_v2_principal_a;
DO $negative$
DECLARE f record; denied boolean := false; changed_query bytea;
BEGIN
  SELECT * INTO STRICT f FROM pg_temp.exact_result_fixture WHERE fixture_name='finalize';
  BEGIN
    PERFORM finality_anchor_exact_result_ledger_v2_candidate.commit_prepare(
      NULL::bytea, f.evidence_raw, f.artifact_raw, f.response_raw, f.receipt_raw,
      f.historical_trust_store_raw, f.before_checkpoint_raw);
  EXCEPTION WHEN null_value_not_allowed THEN denied := true;
  END;
  IF NOT denied THEN RAISE EXCEPTION 'NULL raw input bypassed validation'; END IF;
  changed_query := convert_to(replace(convert_from(f.query_raw,'UTF8'),
    'floor.primary', 'floor.secondary'), 'UTF8');
  denied := false;
  BEGIN
    PERFORM finality_anchor_exact_result_ledger_v2_candidate.resolve_exact(changed_query);
  EXCEPTION WHEN invalid_parameter_value THEN denied := true;
  END;
  IF NOT denied THEN RAISE EXCEPTION 'query/current authorization namespace mismatch was accepted'; END IF;
END
$negative$;
RESET ROLE;

BEGIN ISOLATION LEVEL REPEATABLE READ;
SET ROLE w2cpay_fa_exact_v2_principal_a;
DO $isolation$
DECLARE f record; denied boolean := false;
BEGIN
  SELECT * INTO STRICT f FROM pg_temp.exact_result_fixture WHERE fixture_name='finalize';
  BEGIN
    PERFORM finality_anchor_exact_result_ledger_v2_candidate.resolve_exact(f.query_raw);
  EXCEPTION WHEN invalid_transaction_state THEN denied := true;
  END;
  IF NOT denied THEN RAISE EXCEPTION 'non-READ-COMMITTED Resolve was accepted'; END IF;
END
$isolation$;
ROLLBACK;

SELECT 'FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_CONTRACT_OK|1';
