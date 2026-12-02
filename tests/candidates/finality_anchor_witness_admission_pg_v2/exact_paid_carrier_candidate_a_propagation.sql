\set ON_ERROR_STOP on

-- This is an isolated test seed, not a production provisioner. The complete
-- transaction rolls back after proving Candidate A byte propagation and
-- generic-route refusal.
BEGIN;

DO $seed$
DECLARE intent w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE record_raw bytea := convert_to('{"candidate":"record"}', 'UTF8');
DECLARE before_raw bytea := convert_to('{"candidate":"before"}', 'UTF8');
DECLARE after_raw bytea := convert_to('{"candidate":"after"}', 'UTF8');
DECLARE effect_payload_raw bytea;
DECLARE locator_domain bytea := convert_to('W2CPAY_V28_EXACT_PAID_PROTECTED_INVOICE_LOCATOR_V1', 'UTF8') || decode('00', 'hex');
DECLARE locator_raw bytea;
DECLARE envelope_domain bytea := convert_to('W2CPAY_V28_EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_V1', 'UTF8') || decode('00', 'hex');
DECLARE envelope_raw bytea;
DECLARE golden_effect_payload_raw bytea;
DECLARE golden_locator_raw bytea;
DECLARE golden_envelope_raw bytea;
DECLARE outcome text;
DECLARE consumed_at timestamptz;
DECLARE snapshot_raw bytea;
DECLARE snapshot_sha text;
DECLARE snapshot_outcome text;
BEGIN
  SELECT * INTO STRICT intent
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE intent_id='intent.candidate';
  SELECT * INTO STRICT root
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE principal_id=intent.principal_id;
  golden_effect_payload_raw := convert_to(
    '{"schema":"w2cpay.finality-anchor-witness-workflow-effect.v2"' ||
    ',"business_root_id":"root.finality.primary"' ||
    ',"effect_id":"' || repeat('b',64) || '"' ||
    ',"intent_id":"intent.candidate"' ||
    ',"durable_intent_sha256":"' || repeat('a',64) || '"' ||
    ',"mutation_request_sha256":"' || repeat('c',64) || '"' ||
    ',"operation_id":"operation.v28.exact-paid.candidate"' ||
    ',"operation_kind":"advance-finality-journal"' ||
    ',"target_aggregate_id":"journal.finality.primary"' ||
    ',"expected_aggregate_version":7' ||
    ',"expected_aggregate_state_sha256":"' || repeat('1',64) || '"' ||
    ',"next_aggregate_version":8' ||
    ',"next_aggregate_state_sha256":"' || repeat('2',64) || '"}',
    'UTF8'
  );
  golden_locator_raw :=
    int4send(octet_length(locator_domain)) || locator_domain ||
    int4send(octet_length(convert_to('intent.candidate','UTF8'))) || convert_to('intent.candidate','UTF8') ||
    int4send(16) || uuid_send('28000000-0000-7000-8000-000000000601'::uuid) ||
    int4send(8) || int8send(7);
  golden_envelope_raw :=
    int4send(octet_length(envelope_domain)) || envelope_domain ||
    int4send(octet_length(golden_effect_payload_raw)) || golden_effect_payload_raw ||
    int4send(octet_length(golden_locator_raw)) || golden_locator_raw;
  IF octet_length(golden_envelope_raw)<>970 OR
     encode(sha256(golden_envelope_raw),'hex')<>'98a14361c2deac6cb4733867e8039c192b180e5413218e5021a6ce1e80375848' THEN
    RAISE EXCEPTION 'Candidate A fixed Go/PG envelope golden drifted: len=% sha=%',
      octet_length(golden_envelope_raw), encode(sha256(golden_envelope_raw),'hex');
  END IF;

  effect_payload_raw := convert_to(
    '{"schema":"w2cpay.finality-anchor-witness-workflow-effect.v2"' ||
    ',"business_root_id":"root.finality.primary"' ||
    ',"effect_id":' || to_json(intent.effect_id::text)::text ||
    ',"intent_id":' || to_json(intent.intent_id::text)::text ||
    ',"durable_intent_sha256":' || to_json(intent.canonical_intent_sha256::text)::text ||
    ',"mutation_request_sha256":' || to_json(intent.mutation_request_sha256::text)::text ||
    ',"operation_id":"operation.v28.exact-paid.candidate"' ||
    ',"operation_kind":"advance-finality-journal"' ||
    ',"target_aggregate_id":"journal.finality.primary"' ||
    ',"expected_aggregate_version":7' ||
    ',"expected_aggregate_state_sha256":"' || repeat('1',64) || '"' ||
    ',"next_aggregate_version":8' ||
    ',"next_aggregate_state_sha256":"' || repeat('2',64) || '"}',
    'UTF8'
  );
  locator_raw :=
    int4send(octet_length(locator_domain)) || locator_domain ||
    int4send(octet_length(convert_to(intent.intent_id::text,'UTF8'))) || convert_to(intent.intent_id::text,'UTF8') ||
    int4send(16) || uuid_send('28000000-0000-7000-8000-000000000601'::uuid) ||
    int4send(8) || int8send(7);
  envelope_raw :=
    int4send(octet_length(envelope_domain)) || envelope_domain ||
    int4send(octet_length(effect_payload_raw)) || effect_payload_raw ||
    int4send(octet_length(locator_raw)) || locator_raw;
  IF octet_length(envelope_raw)<>970 THEN
    RAISE EXCEPTION 'Candidate A runtime envelope length drifted: len=%',
      octet_length(envelope_raw);
  END IF;

  IF w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(
       intent.intent_id,intent.effect_id,intent.principal_id,intent.idempotency_key,
       record_raw,encode(sha256(record_raw),'hex')) <> 'PINNED_NEW' THEN
    RAISE EXCEPTION 'Candidate A propagation Record pin was not new';
  END IF;

  -- A self-hashed malformed payload satisfies only the physical constraint.
  -- Roll it back immediately: this is why the real provisioner is unassigned.
  BEGIN
    INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities(
      effect_id,intent_id,outbox_id,payload_raw,payload_sha256
    ) VALUES (
      intent.effect_id,intent.intent_id,'outbox.exact-paid.malformed',decode('0001','hex'),
      encode(sha256(decode('0001','hex')),'hex')
    );
    RAISE EXCEPTION USING ERRCODE='P2398',MESSAGE='rollback malformed test seed';
  EXCEPTION WHEN SQLSTATE 'P2398' THEN NULL;
  END;

  INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities(
    effect_id,intent_id,outbox_id,payload_raw,payload_sha256
  ) VALUES (
    intent.effect_id,intent.intent_id,'outbox.exact-paid.candidate-a',envelope_raw,
    encode(sha256(envelope_raw),'hex')
  );

  BEGIN
    PERFORM set_config('session_replication_role','replica',true);
    UPDATE w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
      SET payload_raw=payload_raw||decode('00','hex') WHERE effect_id=intent.effect_id;
    RAISE EXCEPTION 'stale payload SHA unexpectedly passed the database CHECK';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    UPDATE w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
      SET outbox_id='outbox.exact-paid.rebound' WHERE effect_id=intent.effect_id;
    RAISE EXCEPTION 'immutable Candidate A row unexpectedly changed';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
  BEGIN
    DELETE FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
      WHERE effect_id=intent.effect_id;
    RAISE EXCEPTION 'immutable Candidate A row unexpectedly deleted';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;

  SELECT result.admitted_at,result.outcome_sha256 INTO consumed_at,outcome
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(
    intent.intent_id,intent.canonical_intent_sha256,repeat('e',64),
    intent.effect_id,intent.principal_id,intent.state_namespace,intent.operation,
    intent.idempotency_key,intent.mutation_request_sha256,
    root.current_witness_policy_sha256,root.current_policy_revision,
    record_raw,encode(sha256(record_raw),'hex'),
    before_raw,encode(sha256(before_raw),'hex'),
    after_raw,encode(sha256(after_raw),'hex'),
    clock_timestamp()-interval '1 second',clock_timestamp()+interval '60 seconds'
  ) result;
  IF consumed_at IS NULL OR outcome !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'Candidate A Admission consume did not return terminal identity';
  END IF;

  SELECT outbox_payload_raw,outbox_payload_sha256,outcome_sha256
    INTO STRICT snapshot_raw,snapshot_sha,snapshot_outcome
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
    intent.intent_id,intent.canonical_intent_sha256,repeat('e',64),
    intent.effect_id,intent.principal_id,intent.state_namespace,intent.operation,
    intent.idempotency_key,intent.mutation_request_sha256,
    root.current_witness_policy_sha256,root.current_policy_revision,
    encode(sha256(record_raw),'hex'),outcome
  );
  IF snapshot_raw<>envelope_raw OR
     snapshot_sha<>encode(sha256(envelope_raw),'hex') OR
     snapshot_outcome<>outcome OR NOT EXISTS(
       SELECT 1 FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox o
       WHERE o.effect_id=intent.effect_id AND o.intent_id=intent.intent_id AND
             o.outbox_id='outbox.exact-paid.candidate-a' AND
             o.payload_raw=envelope_raw AND o.payload_sha256=snapshot_sha
     ) THEN
    RAISE EXCEPTION 'Candidate A raw/SHA propagation into StoredConsumption drifted';
  END IF;
END
$seed$;

SELECT intent.intent_id::text AS intent_id,
       intent.canonical_intent_sha256::text AS durable_sha,
       repeat('e',64) AS locked_sha,
       intent.effect_id::text AS effect_id,intent.principal_id::text AS principal_id,
       intent.state_namespace::text AS state_namespace,intent.operation,
       intent.idempotency_key::text AS idempotency_key,
       intent.mutation_request_sha256::text AS mutation_sha,
       root.current_witness_policy_sha256::text AS policy_sha,
       root.current_policy_revision::text AS policy_revision,
       journal.record_sha256::text AS record_sha,journal.outcome_sha256::text AS outcome_sha,
       encode(convert_to(
         '{"schema":"w2cpay.finality-anchor-witness-dispatch-fence-consumption.v2"' ||
         ',"fence_identity_sha256":' || to_json(fence.armed_fence_sha256::text)::text ||
         ',"record_sha256":' || to_json(journal.record_sha256::text)::text ||
         ',"stored_consumption_outcome_sha256":' || to_json(journal.outcome_sha256::text)::text || '}',
         'UTF8'),'hex') AS consumed_hex
FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents intent
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots root USING(principal_id)
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals journal USING(intent_id)
JOIN w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences fence USING(intent_id)
WHERE intent.intent_id='intent.candidate'
\gset exact_paid_

SET LOCAL synchronous_commit = 'on';
SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '4s';
SET LOCAL idle_in_transaction_session_timeout = '70s';
SET LOCAL SESSION AUTHORIZATION w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a;
SELECT encode(w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(
  'principal.candidate','FENCE_CONSUMPTION',:'exact_paid_intent_id',:'exact_paid_durable_sha',
  :'exact_paid_locked_sha',:'exact_paid_effect_id',:'exact_paid_principal_id',
  :'exact_paid_state_namespace',:'exact_paid_operation',:'exact_paid_idempotency_key',
  :'exact_paid_mutation_sha',:'exact_paid_policy_sha',:'exact_paid_policy_revision'::bigint,
  :'exact_paid_record_sha',:'exact_paid_outcome_sha',decode(:'exact_paid_consumed_hex','hex'),
  encode(sha256(decode(:'exact_paid_consumed_hex','hex')),'hex')
),'hex') AS consumed_result
\gset exact_paid_
RESET SESSION AUTHORIZATION;

DO $fence_assert$
BEGIN
  IF NOT EXISTS(
    SELECT 1
    FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences f
    JOIN w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals j USING(intent_id)
    WHERE f.intent_id='intent.candidate' AND f.phase='CONSUMED' AND
          f.stored_consumption_outcome_sha256=j.outcome_sha256 AND
          f.consumed_fence_sha256=encode(sha256(f.consumed_fence_raw),'hex')
  ) THEN
    RAISE EXCEPTION 'Candidate A StoredConsumption outcome did not reach ConsumedFence';
  END IF;
END
$fence_assert$;

INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections(
  business_root_id,aggregate_id,aggregate_version,aggregate_state_sha256
) VALUES ('root.finality.primary','journal.finality.primary',7,repeat('1',64));

SELECT set_config('w2cpay.test_exact_paid_effect_id', :'exact_paid_effect_id', true);
SET LOCAL SESSION AUTHORIZATION w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a;
DO $route_refusal$
BEGIN
  BEGIN
    PERFORM * FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v2(
      'root.finality.primary',current_setting('w2cpay.test_exact_paid_effect_id')
    );
    RAISE EXCEPTION USING ERRCODE='P2399',MESSAGE='binary exact-paid envelope entered generic Workflow';
  EXCEPTION
    WHEN SQLSTATE 'P2301' THEN NULL;
    WHEN SQLSTATE '22P02' THEN NULL;
    WHEN SQLSTATE '22021' THEN NULL;
  END;
END
$route_refusal$;
RESET SESSION AUTHORIZATION;

DO $route_side_effect_assert$
BEGIN
  IF NOT EXISTS(
       SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections
       WHERE business_root_id='root.finality.primary' AND aggregate_id='journal.finality.primary' AND
             aggregate_version=7
     ) OR
     EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts) OR
     EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks) THEN
    RAISE EXCEPTION 'generic Workflow refusal left an exact-paid side effect';
  END IF;
END
$route_side_effect_assert$;

ROLLBACK;

DO $rollback_assert$
BEGIN
  IF EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities) OR
     EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox) OR
     EXISTS(SELECT 1 FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals) OR
     NOT EXISTS(
       SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
       WHERE intent_id='intent.candidate' AND phase='ARMED'
     ) THEN
    RAISE EXCEPTION 'Candidate A rollback left partial propagation facts';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_EXACT_PAID_CARRIER_A_PROPAGATION_PG_OK|1';
END
$rollback_assert$;
