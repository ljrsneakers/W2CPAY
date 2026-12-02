\set ON_ERROR_STOP on

DO $integration$
DECLARE intent w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents%ROWTYPE;
DECLARE root w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots%ROWTYPE;
DECLARE record_raw bytea := convert_to('{"candidate":"record"}', 'UTF8');
DECLARE before_raw bytea := convert_to('{"candidate":"before"}', 'UTF8');
DECLARE after_raw bytea := convert_to('{"candidate":"after"}', 'UTF8');
DECLARE payload_raw bytea := convert_to('{"candidate":"outbox"}', 'UTF8');
DECLARE locked_intent_sha text := repeat('e', 64);
DECLARE consumed_at timestamptz;
DECLARE outcome text;
DECLARE joined_count integer;
DECLARE fact_count integer;
BEGIN
  SELECT * INTO STRICT intent
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE intent_id = 'intent.candidate';
  IF w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(
       intent.intent_id,intent.effect_id,intent.principal_id,intent.idempotency_key,
       record_raw,encode(sha256(record_raw),'hex')) <> 'PINNED_NEW' THEN
    RAISE EXCEPTION 'first observed Record pin was not new';
  END IF;
  IF w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(
       intent.intent_id,intent.effect_id,intent.principal_id,intent.idempotency_key,
       record_raw,encode(sha256(record_raw),'hex')) <> 'EXACT_EXISTING' THEN
    RAISE EXCEPTION 'exact observed Record pin replay failed';
  END IF;
  BEGIN
    PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._pin_observed_record_v2(
      intent.intent_id,intent.effect_id,intent.principal_id,intent.idempotency_key,
      convert_to('{"candidate":"replacement"}','UTF8'),
      encode(sha256(convert_to('{"candidate":"replacement"}','UTF8')),'hex'));
    RAISE EXCEPTION 'observed Record replacement unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE 'P2201' THEN NULL;
  END;
  SELECT * INTO STRICT intent
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents
  WHERE intent_id = 'intent.candidate';
  SELECT * INTO STRICT root
  FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots
  WHERE principal_id = intent.principal_id;

  INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities(
    effect_id,intent_id,outbox_id,payload_raw,payload_sha256
  ) VALUES (
    intent.effect_id,intent.intent_id,'outbox.candidate',payload_raw,encode(sha256(payload_raw),'hex')
  );
  BEGIN
    UPDATE w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
      SET outbox_id='outbox.replacement' WHERE effect_id=intent.effect_id;
    RAISE EXCEPTION 'protected consumer authority replacement unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;

  SELECT result.admitted_at, result.outcome_sha256 INTO consumed_at, outcome
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(
    intent.intent_id, intent.canonical_intent_sha256, locked_intent_sha,
    intent.effect_id, intent.principal_id, intent.state_namespace, intent.operation,
    intent.idempotency_key, intent.mutation_request_sha256,
    root.current_witness_policy_sha256, root.current_policy_revision,
    record_raw, encode(sha256(record_raw), 'hex'),
    before_raw, encode(sha256(before_raw), 'hex'),
    after_raw, encode(sha256(after_raw), 'hex'),
    clock_timestamp() - interval '1 second', clock_timestamp() + interval '60 seconds'
  ) AS result;
  IF consumed_at IS NULL OR outcome IS NULL OR outcome = repeat('0', 64) THEN
    RAISE EXCEPTION 'protected consume did not return exact terminal identity';
  END IF;

  SELECT count(*) INTO joined_count
  FROM w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
    intent.intent_id, intent.canonical_intent_sha256, locked_intent_sha,
    intent.effect_id, intent.principal_id, intent.state_namespace, intent.operation,
    intent.idempotency_key, intent.mutation_request_sha256,
    root.current_witness_policy_sha256, root.current_policy_revision,
    encode(sha256(record_raw), 'hex'), outcome
  );
  IF joined_count <> 1 THEN
    RAISE EXCEPTION 'authoritative consumption complete join missing';
  END IF;

  SELECT
    (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals) +
    (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones) +
    (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations) +
    (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox)
  INTO fact_count;
  IF fact_count <> 4 THEN
    RAISE EXCEPTION 'atomic consumption fact count mismatch';
  END IF;

  BEGIN
    PERFORM * FROM w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(
      intent.intent_id, intent.canonical_intent_sha256, locked_intent_sha,
      intent.effect_id, intent.principal_id, intent.state_namespace, intent.operation,
      intent.idempotency_key, intent.mutation_request_sha256,
      root.current_witness_policy_sha256, root.current_policy_revision,
      record_raw, repeat('f', 64), before_raw, encode(sha256(before_raw), 'hex'),
      after_raw, encode(sha256(after_raw), 'hex'), clock_timestamp() - interval '1 second',
      clock_timestamp() + interval '60 seconds'
    );
    RAISE EXCEPTION 'digest mismatch unexpectedly committed';
  EXCEPTION WHEN SQLSTATE 'P2201' THEN
    NULL;
  END;

  SELECT
    (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals) +
    (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones) +
    (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations) +
    (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox)
  INTO fact_count;
  IF fact_count <> 4 THEN
    RAISE EXCEPTION 'failed consume left partial facts';
  END IF;

  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_ADMISSION_PG_V2_ATOMIC_JOIN_OK|1';
END
$integration$;

SELECT intent.intent_id::text AS intent_id,
       intent.canonical_intent_sha256::text AS durable_sha,
       repeat('e', 64) AS locked_sha,
       intent.effect_id::text AS effect_id, intent.principal_id::text AS principal_id,
       intent.state_namespace::text AS state_namespace, intent.operation,
       intent.idempotency_key::text AS idempotency_key,
       intent.mutation_request_sha256::text AS mutation_sha,
       root.current_witness_policy_sha256::text AS policy_sha,
       root.current_policy_revision::text AS policy_revision,
       journal.record_sha256::text AS record_sha, journal.outcome_sha256::text AS outcome_sha,
       encode(convert_to(
         '{"schema":"w2cpay.finality-anchor-witness-dispatch-fence-consumption.v2"' ||
         ',"fence_identity_sha256":' || to_json(fence.armed_fence_sha256::text)::text ||
         ',"record_sha256":' || to_json(journal.record_sha256::text)::text ||
         ',"stored_consumption_outcome_sha256":' || to_json(journal.outcome_sha256::text)::text || '}',
         'UTF8'), 'hex') AS consumed_hex
FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents intent
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots root USING (principal_id)
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals journal USING (intent_id)
JOIN w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences fence USING (intent_id)
WHERE intent.intent_id = 'intent.candidate'
\gset terminal_

SET SESSION AUTHORIZATION w2cpay_fa_witness_dispatch_fence_pg_v2_consumer_a;
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL synchronous_commit = 'on';
SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '4s';
SET LOCAL idle_in_transaction_session_timeout = '70s';
SELECT encode(w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(
  'principal.candidate', 'FENCE_CONSUMPTION', :'terminal_intent_id', :'terminal_durable_sha',
  :'terminal_locked_sha', :'terminal_effect_id', :'terminal_principal_id',
  :'terminal_state_namespace', :'terminal_operation', :'terminal_idempotency_key',
  :'terminal_mutation_sha', :'terminal_policy_sha', :'terminal_policy_revision'::bigint,
  :'terminal_record_sha', :'terminal_outcome_sha', decode(:'terminal_consumed_hex', 'hex'),
  encode(sha256(decode(:'terminal_consumed_hex', 'hex')), 'hex')
), 'hex') AS returned_consumed_hex
\gset terminal_
COMMIT;
RESET SESSION AUTHORIZATION;

DO $terminal_assert$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences
    WHERE intent_id = 'intent.candidate' AND phase = 'CONSUMED' AND
          consumed_fence_sha256 = encode(sha256(consumed_fence_raw), 'hex') AND
          consumed_record_sha256 IS NOT NULL AND stored_consumption_outcome_sha256 IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'exact ARMED to CONSUMED transition missing';
  END IF;
  RAISE NOTICE 'FINALITY_ANCHOR_WITNESS_FENCE_PG_V2_CONSUMED_SQL_OK|1';
END
$terminal_assert$;
