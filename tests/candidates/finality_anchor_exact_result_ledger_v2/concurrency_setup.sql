\set ON_ERROR_STOP on

DO $roles$
DECLARE role_name text;
BEGIN
  FOREACH role_name IN ARRAY ARRAY[
    'w2cpay_fa_exact_v2_same',
    'w2cpay_fa_exact_v2_barrier',
    'w2cpay_fa_exact_v2_unknown',
    'w2cpay_fa_exact_v2_cas'
  ] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = role_name) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', role_name);
    END IF;
    EXECUTE format('GRANT w2cpay_fa_exact_v2_mutator, w2cpay_fa_exact_v2_resolver TO %I', role_name);
  END LOOP;
END
$roles$;

INSERT INTO finality_anchor_exact_result_ledger_v2_candidate.state_namespaces(state_namespace)
VALUES ('floor.concurrent.same'), ('floor.concurrent.barrier'),
       ('floor.concurrent.unknown'), ('floor.concurrent.cas');
INSERT INTO finality_anchor_exact_result_ledger_v2_candidate.principal_authorizations(
  actor_role, principal_id, principal_binding_sha256, authorization_generation,
  state_namespace, active, may_mutate, may_resolve, may_tombstone
) VALUES
  ('w2cpay_fa_exact_v2_same', 'principal.concurrent.same', repeat('b',64), 7,
   'floor.concurrent.same', true, true, true, false),
  ('w2cpay_fa_exact_v2_barrier', 'principal.concurrent.barrier', repeat('c',64), 7,
   'floor.concurrent.barrier', true, true, true, false),
  ('w2cpay_fa_exact_v2_unknown', 'principal.concurrent.unknown', repeat('2',64), 7,
   'floor.concurrent.unknown', true, true, true, false),
  ('w2cpay_fa_exact_v2_cas', 'principal.concurrent.cas', repeat('d',64), 7,
   'floor.concurrent.cas', true, true, true, false);
INSERT INTO finality_anchor_exact_result_ledger_v2_candidate.trust_policies(
  state_namespace,policy_generation,minimum_anchor_trust_sequence,policy_floor_sha256
) VALUES
  ('floor.concurrent.same',3,17,repeat('7',64)),
  ('floor.concurrent.barrier',3,17,repeat('6',64)),
  ('floor.concurrent.unknown',3,17,repeat('2',64)),
  ('floor.concurrent.cas',3,17,repeat('5',64));
INSERT INTO finality_anchor_exact_result_ledger_v2_candidate.state_versions(
  state_namespace, state_sequence, previous_state_sequence, current_checkpoint_sha256,
  pending_prepare_sha256, pending_state_sha256, pending_transition_operation, result_id
) VALUES
  ('floor.concurrent.same', 1, 0,
   finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.floor.concurrent.same"}','UTF8')),
   repeat('0',64), repeat('0',64), '', NULL),
  ('floor.concurrent.barrier', 1, 0,
   finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.floor.concurrent.barrier"}','UTF8')),
   repeat('0',64), repeat('0',64), '', NULL),
  ('floor.concurrent.unknown', 1, 0,
   finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.floor.concurrent.unknown"}','UTF8')),
   repeat('0',64), repeat('0',64), '', NULL),
  ('floor.concurrent.cas', 1, 0,
   finality_anchor_exact_result_ledger_v2_candidate._sha256(convert_to('{"fixture":"checkpoint.floor.concurrent.cas"}','UTF8')),
   repeat('0',64), repeat('0',64), '', NULL);

CREATE TABLE public.exact_result_concurrency_fixture (
  fixture_name text PRIMARY KEY,
  actor_role name NOT NULL,
  state_namespace text NOT NULL,
  principal_binding_sha256 text NOT NULL,
  request_raw bytea NOT NULL,
  evidence_raw bytea NOT NULL,
  artifact_raw bytea NOT NULL,
  response_raw bytea NOT NULL,
  receipt_raw bytea NOT NULL,
  query_raw bytea NOT NULL,
  pending_state_sha256 text NOT NULL,
  historical_trust_store_raw bytea NOT NULL,
  before_checkpoint_raw bytea NOT NULL
);
REVOKE ALL ON public.exact_result_concurrency_fixture FROM PUBLIC;

CREATE FUNCTION pg_temp.add_prepare_fixture(
  fixture_name_value text,
  actor_role_value name,
  namespace_value text,
  binding_value text,
  request_id_value text,
  idempotency_key_value text,
  pending_state_value text
) RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $fn$
DECLARE
  evidence_raw_value bytea;
  request_raw_value bytea;
  request_digest_value text;
  artifact_raw_value bytea;
  artifact_digest_value text;
  response_raw_value bytea;
  receipt_raw_value bytea;
  query_raw_value bytea;
  checkpoint_raw_value bytea;
  checkpoint_digest_value text;
  trust_raw_value bytea;
BEGIN
  checkpoint_raw_value := convert_to('{"fixture":"checkpoint.' || namespace_value || '"}','UTF8');
  checkpoint_digest_value := finality_anchor_exact_result_ledger_v2_candidate._sha256(checkpoint_raw_value);
  trust_raw_value := convert_to('{"fixture":"trust.' || namespace_value || '"}','UTF8');
  evidence_raw_value := convert_to(
    '{"schema":"w2cpay.finality-anchor-prepare-evidence.v2","current_epoch":41,"current_floor_sha256":"' || repeat('e',64) ||
    '","next_epoch":42,"next_floor_sha256":"' || repeat('f',64) ||
    '","handoff_receipt_sha256":"' || repeat('9',64) ||
    '","pending_state_sha256":"' || pending_state_value ||
    '","transition_operation":"commit-bundle"}', 'UTF8');
  request_raw_value := convert_to(
    '{"schema":"w2cpay.finality-anchor-mutation-request.v2","request_id":"' || request_id_value ||
    '","idempotency_key":"' || idempotency_key_value || '","operation":"prepare","state_namespace":"' || namespace_value ||
    '","principal_binding_sha256":"' || binding_value || '","expected_state_sequence":1,' ||
    '"expected_checkpoint_sha256":"' || checkpoint_digest_value || '","expected_pending_prepare_sha256":"' || repeat('0',64) ||
    '","evidence_schema":"w2cpay.finality-anchor-prepare-evidence.v2","evidence_sha256":"' ||
    finality_anchor_exact_result_ledger_v2_candidate._sha256(evidence_raw_value) || '","evidence":' ||
    convert_from(evidence_raw_value,'UTF8') || '}', 'UTF8');
  request_digest_value := finality_anchor_exact_result_ledger_v2_candidate._request_digest('prepare', request_raw_value);
  artifact_raw_value := convert_to(
    '{"schema":"w2cpay.finality-floor-anchor-prepare.v1","verification_policy_version":1,"witness_set_id":"witness.primary",' ||
    '"current_checkpoint_sha256":"' || checkpoint_digest_value || '","current_epoch":41,"current_floor_sha256":"' || repeat('e',64) ||
    '","next_epoch":42,"next_floor_sha256":"' || repeat('f',64) || '","handoff_receipt_sha256":"' || repeat('9',64) ||
    '","operation":"commit-bundle","nonce":"nonce.' || idempotency_key_value || '","issued_at":"2026-08-09T00:00:00.000000Z",' ||
    '"expires_at":"2027-08-09T00:00:00.000000Z","signatures":[{"key_id":"key.a","signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}', 'UTF8');
  artifact_digest_value := finality_anchor_exact_result_ledger_v2_candidate._sha256(artifact_raw_value);
  response_raw_value := convert_to(
    '{"schema":"w2cpay.finality-anchor-mutation-response.v2","request_id":"' || request_id_value ||
    '","idempotency_key":"' || idempotency_key_value || '","operation":"prepare","mutation_request_sha256":"' ||
    request_digest_value || '","status":"OK","artifact_type":"w2cpay.finality-floor-anchor-prepare.v1",' ||
    '"artifact_sha256":"' || artifact_digest_value || '","artifact_base64":"' ||
    finality_anchor_exact_result_ledger_v2_candidate._base64url(artifact_raw_value) ||
    '","witness_state_sequence":2,"current_checkpoint_sha256":"' || checkpoint_digest_value ||
    '","pending_prepare_sha256":"' || artifact_digest_value || '"}', 'UTF8');
  receipt_raw_value := convert_to(
    '{"schema":"w2cpay.finality-anchor-signed-result-receipt.v2","verification_policy_version":2,"witness_set_id":"witness.primary",' ||
    '"anchor_trust_store_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(trust_raw_value) || '","anchor_trust_sequence":17,"state_namespace":"' || namespace_value ||
    '","principal_binding_sha256":"' || binding_value || '","authorization_generation":7,"request_id":"' || request_id_value ||
    '","idempotency_key":"' || idempotency_key_value || '","mutation_operation":"prepare","transition_operation":"commit-bundle",' ||
    '"mutation_request_sha256":"' || request_digest_value || '","request_evidence_schema":"w2cpay.finality-anchor-prepare-evidence.v2",' ||
    '"request_evidence_sha256":"' || finality_anchor_exact_result_ledger_v2_candidate._sha256(evidence_raw_value) ||
    '","artifact_type":"w2cpay.finality-floor-anchor-prepare.v1","artifact_sha256":"' || artifact_digest_value ||
    '","before_state_sequence":1,"after_state_sequence":2,"before_current_checkpoint_sha256":"' || checkpoint_digest_value ||
    '","before_pending_prepare_sha256":"' || repeat('0',64) || '","before_pending_state_sha256":"' || repeat('0',64) ||
    '","before_pending_transition_operation":"","after_current_checkpoint_sha256":"' || checkpoint_digest_value ||
    '","after_pending_prepare_sha256":"' || artifact_digest_value || '","after_pending_state_sha256":"' || pending_state_value ||
    '","after_pending_transition_operation":"commit-bundle","completed_at":"2026-08-09T00:00:01.000000Z",' ||
    '"signatures":[{"key_id":"key.a","signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}', 'UTF8');
  query_raw_value := convert_to(
    '{"schema":"w2cpay.finality-anchor-result-query.v1","state_namespace":"' || namespace_value ||
    '","principal_binding_sha256":"' || binding_value || '","operation":"prepare","idempotency_key":"' || idempotency_key_value ||
    '","mutation_request_sha256":"' || request_digest_value || '"}', 'UTF8');
  INSERT INTO public.exact_result_concurrency_fixture VALUES (
    fixture_name_value, actor_role_value, namespace_value, binding_value,
    request_raw_value, evidence_raw_value, artifact_raw_value, response_raw_value,
    receipt_raw_value, query_raw_value, pending_state_value,
    trust_raw_value, checkpoint_raw_value
  );
END
$fn$;

SELECT pg_temp.add_prepare_fixture('same', 'w2cpay_fa_exact_v2_same',
  'floor.concurrent.same', repeat('b',64), 'request.concurrent.same',
  'idem.concurrent.same', repeat('6',64));
SELECT pg_temp.add_prepare_fixture('barrier', 'w2cpay_fa_exact_v2_barrier',
  'floor.concurrent.barrier', repeat('c',64), 'request.concurrent.barrier',
  'idem.concurrent.barrier', repeat('5',64));
SELECT pg_temp.add_prepare_fixture('unknown', 'w2cpay_fa_exact_v2_unknown',
  'floor.concurrent.unknown', repeat('2',64), 'request.concurrent.unknown',
  'idem.concurrent.unknown', repeat('1',64));
SELECT pg_temp.add_prepare_fixture('cas-a', 'w2cpay_fa_exact_v2_cas',
  'floor.concurrent.cas', repeat('d',64), 'request.concurrent.cas.a',
  'idem.concurrent.cas.a', repeat('4',64));
SELECT pg_temp.add_prepare_fixture('cas-b', 'w2cpay_fa_exact_v2_cas',
  'floor.concurrent.cas', repeat('d',64), 'request.concurrent.cas.b',
  'idem.concurrent.cas.b', repeat('3',64));

GRANT SELECT ON public.exact_result_concurrency_fixture TO
  w2cpay_fa_exact_v2_same, w2cpay_fa_exact_v2_barrier,
  w2cpay_fa_exact_v2_unknown, w2cpay_fa_exact_v2_cas;

SELECT 'FINALITY_ANCHOR_EXACT_RESULT_LEDGER_V2_CONCURRENCY_SETUP_OK|1';
