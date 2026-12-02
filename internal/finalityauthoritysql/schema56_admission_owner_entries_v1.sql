-- Schema56 source unit: protected Admission owner-to-owner entry functions.
-- Install after the Intent owner entries and Admission authority relations.
-- LOGIN roles receive neither schema usage nor EXECUTE from this source unit.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_admission_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_carrier_source_v1(
  requested_effect_id text
) RETURNS TABLE (
  effect_id text,
  intent_id text,
  outbox_id text,
  payload_raw bytea,
  payload_sha256 text
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
SELECT
  c.effect_id::text,
  c.intent_id::text,
  c.outbox_id::text,
  c.payload_raw,
  c.payload_sha256::text
FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities AS c
WHERE c.effect_id = requested_effect_id
ORDER BY c.effect_id
FOR UPDATE OF c;
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_stored_consumption_source_v1(
  requested_effect_id text
) RETURNS TABLE (
  journal_intent_id text,
  journal_durable_intent_sha256 text,
  journal_locked_intent_sha256 text,
  journal_effect_id text,
  journal_principal_id text,
  journal_state_namespace text,
  journal_operation text,
  journal_idempotency_key text,
  journal_mutation_request_sha256 text,
  journal_endpoint_policy_sha256 text,
  journal_policy_revision bigint,
  journal_record_raw bytea,
  journal_record_sha256 text,
  journal_verified_at timestamp with time zone,
  journal_valid_through timestamp with time zone,
  journal_admitted_at timestamp with time zone,
  journal_outcome_sha256 text,
  tombstone_effect_id text,
  tombstone_intent_id text,
  tombstone_record_sha256 text,
  tombstone_outcome_sha256 text,
  transition_intent_id text,
  transition_state_namespace text,
  transition_before_state_raw bytea,
  transition_before_state_sha256 text,
  transition_after_state_raw bytea,
  transition_after_state_sha256 text,
  transition_record_sha256 text,
  outbox_id text,
  outbox_intent_id text,
  outbox_effect_id text,
  outbox_record_sha256 text,
  outbox_policy_revision bigint,
  outbox_before_state_sha256 text,
  outbox_after_state_sha256 text,
  outbox_payload_raw bytea,
  outbox_payload_sha256 text
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
SELECT
  j.intent_id::text,
  j.durable_intent_sha256::text,
  j.locked_intent_sha256::text,
  j.effect_id::text,
  j.principal_id::text,
  j.state_namespace::text,
  j.operation,
  j.idempotency_key::text,
  j.mutation_request_sha256::text,
  j.endpoint_policy_sha256::text,
  j.policy_revision,
  j.record_raw,
  j.record_sha256::text,
  j.verified_at,
  j.valid_through,
  j.admitted_at,
  j.outcome_sha256::text,
  t.effect_id::text,
  t.intent_id::text,
  t.record_sha256::text,
  t.outcome_sha256::text,
  s.intent_id::text,
  s.state_namespace::text,
  s.before_state_raw,
  s.before_state_sha256::text,
  s.after_state_raw,
  s.after_state_sha256::text,
  s.record_sha256::text,
  o.outbox_id::text,
  o.intent_id::text,
  o.effect_id::text,
  o.record_sha256::text,
  o.policy_revision,
  o.before_state_sha256::text,
  o.after_state_sha256::text,
  o.payload_raw,
  o.payload_sha256::text
FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals AS j
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones AS t
  ON t.effect_id = j.effect_id
 AND t.intent_id = j.intent_id
 AND t.record_sha256 = j.record_sha256
 AND t.outcome_sha256 = j.outcome_sha256
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations AS s
  ON s.intent_id = j.intent_id
 AND s.state_namespace = j.state_namespace
 AND s.record_sha256 = j.record_sha256
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox AS o
  ON o.intent_id = j.intent_id
 AND o.effect_id = j.effect_id
 AND o.record_sha256 = j.record_sha256
 AND o.policy_revision = j.policy_revision
 AND o.before_state_sha256 = s.before_state_sha256
 AND o.after_state_sha256 = s.after_state_sha256
WHERE j.effect_id = requested_effect_id
ORDER BY j.effect_id
FOR SHARE OF j, t, s, o;
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(
  expected_intent_id text,
  expected_durable_intent_sha256 text,
  expected_intent_sha256 text,
  expected_effect_id text,
  expected_principal_id text,
  expected_state_namespace text,
  expected_operation text,
  expected_idempotency_key text,
  expected_mutation_request_sha256 text,
  expected_endpoint_policy_sha256 text,
  expected_policy_revision bigint,
  expected_record_sha256 text,
  expected_outcome_sha256 text
) RETURNS SETOF
  w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE journal
  w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals%ROWTYPE;
DECLARE tombstone
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones%ROWTYPE;
DECLARE transition
  w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations%ROWTYPE;
DECLARE outbox
  w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox%ROWTYPE;
BEGIN
  SELECT * INTO journal
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
  WHERE intent_id = expected_intent_id
  FOR SHARE;
  SELECT * INTO tombstone
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
  WHERE effect_id = expected_effect_id
  FOR SHARE;
  SELECT * INTO transition
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
  WHERE intent_id = expected_intent_id
  FOR SHARE;
  SELECT * INTO outbox
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
  WHERE intent_id = expected_intent_id
  FOR SHARE;

  IF journal.intent_id IS NULL
     OR tombstone.effect_id IS NULL
     OR transition.intent_id IS NULL
     OR outbox.outbox_id IS NULL
     OR journal.durable_intent_sha256 IS DISTINCT FROM expected_durable_intent_sha256
     OR journal.locked_intent_sha256 IS DISTINCT FROM expected_intent_sha256
     OR journal.effect_id IS DISTINCT FROM expected_effect_id
     OR journal.principal_id IS DISTINCT FROM expected_principal_id
     OR journal.state_namespace IS DISTINCT FROM expected_state_namespace
     OR journal.operation IS DISTINCT FROM expected_operation
     OR journal.idempotency_key IS DISTINCT FROM expected_idempotency_key
     OR journal.mutation_request_sha256 IS DISTINCT FROM expected_mutation_request_sha256
     OR journal.endpoint_policy_sha256 IS DISTINCT FROM expected_endpoint_policy_sha256
     OR journal.policy_revision IS DISTINCT FROM expected_policy_revision
     OR journal.record_sha256 IS DISTINCT FROM expected_record_sha256
     OR journal.outcome_sha256 IS DISTINCT FROM expected_outcome_sha256
     OR tombstone.intent_id IS DISTINCT FROM journal.intent_id
     OR tombstone.record_sha256 IS DISTINCT FROM journal.record_sha256
     OR tombstone.outcome_sha256 IS DISTINCT FROM journal.outcome_sha256
     OR transition.state_namespace IS DISTINCT FROM journal.state_namespace
     OR transition.record_sha256 IS DISTINCT FROM journal.record_sha256
     OR outbox.effect_id IS DISTINCT FROM journal.effect_id
     OR outbox.record_sha256 IS DISTINCT FROM journal.record_sha256
     OR outbox.policy_revision IS DISTINCT FROM journal.policy_revision
     OR outbox.before_state_sha256 IS DISTINCT FROM transition.before_state_sha256
     OR outbox.after_state_sha256 IS DISTINCT FROM transition.after_state_sha256 THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201',
      MESSAGE = 'authoritative consumption join mismatch';
  END IF;

  RETURN QUERY SELECT
    'w2cpay.finality-anchor-witness-consumption.v2'::text,
    journal.intent_id::text,
    journal.durable_intent_sha256::text,
    journal.locked_intent_sha256::text,
    journal.effect_id::text,
    journal.principal_id::text,
    journal.state_namespace::text,
    journal.operation,
    journal.idempotency_key::text,
    journal.mutation_request_sha256::text,
    journal.endpoint_policy_sha256::text,
    journal.policy_revision,
    journal.record_raw,
    journal.record_sha256::text,
    transition.before_state_raw,
    transition.before_state_sha256::text,
    transition.after_state_raw,
    transition.after_state_sha256::text,
    outbox.outbox_id::text,
    outbox.intent_id::text,
    outbox.effect_id::text,
    outbox.record_sha256::text,
    outbox.policy_revision,
    outbox.before_state_sha256::text,
    outbox.after_state_sha256::text,
    outbox.payload_raw,
    outbox.payload_sha256::text,
    pg_catalog.to_char(
      journal.verified_at AT TIME ZONE 'UTC',
      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    ),
    pg_catalog.to_char(
      journal.valid_through AT TIME ZONE 'UTC',
      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    ),
    pg_catalog.to_char(
      journal.admitted_at AT TIME ZONE 'UTC',
      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
    ),
    journal.outcome_sha256::text;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(
  requested_intent_id text,
  requested_durable_intent_sha256 text,
  requested_locked_intent_sha256 text,
  requested_effect_id text,
  requested_principal_id text,
  requested_state_namespace text,
  requested_operation text,
  requested_idempotency_key text,
  requested_mutation_request_sha256 text,
  requested_endpoint_policy_sha256 text,
  requested_policy_revision bigint,
  requested_record_raw bytea,
  requested_record_sha256 text,
  requested_before_state_raw bytea,
  requested_before_state_sha256 text,
  requested_after_state_raw bytea,
  requested_after_state_sha256 text,
  requested_verified_at timestamp with time zone,
  requested_valid_through timestamp with time zone
) RETURNS TABLE (
  admitted_at timestamp with time zone,
  outcome_sha256 text
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE authority record;
DECLARE consumer
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities%ROWTYPE;
DECLARE existing_journal
  w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals%ROWTYPE;
DECLARE existing_tombstone
  w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones%ROWTYPE;
DECLARE existing_transition
  w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations%ROWTYPE;
DECLARE existing_outbox
  w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox%ROWTYPE;
DECLARE existing_count bigint;
DECLARE consume_at timestamp with time zone;
DECLARE verified_text text;
DECLARE valid_through_text text;
DECLARE admitted_text text;
DECLARE fields_raw bytea;
DECLARE computed_outcome text;
BEGIN
  PERFORM w2cpay_finality_anchor_witness_intent_pg_v2._lock_creation_v2(
    requested_intent_id,
    requested_effect_id,
    requested_principal_id,
    requested_idempotency_key
  );
  PERFORM
    w2cpay_finality_anchor_witness_intent_pg_v2._lock_admission_consumption_rows_v2(
      requested_principal_id,
      requested_effect_id,
      requested_intent_id,
      requested_idempotency_key
    );

  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_intent_pg_v2._admission_authority_source_v2(
    requested_effect_id
  );
  SELECT * INTO STRICT consumer
  FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
  WHERE effect_id = requested_effect_id
  FOR SHARE;

  SELECT
    (SELECT pg_catalog.count(*)
     FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
     WHERE intent_id = requested_intent_id
        OR effect_id = requested_effect_id
        OR (principal_id = requested_principal_id
            AND idempotency_key = requested_idempotency_key))
    +
    (SELECT pg_catalog.count(*)
     FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
     WHERE intent_id = requested_intent_id OR effect_id = requested_effect_id)
    +
    (SELECT pg_catalog.count(*)
     FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
     WHERE intent_id = requested_intent_id
        OR (state_namespace = requested_state_namespace
            AND after_state_sha256 = requested_after_state_sha256))
    +
    (SELECT pg_catalog.count(*)
     FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
     WHERE intent_id = requested_intent_id
        OR effect_id = requested_effect_id
        OR outbox_id = consumer.outbox_id)
  INTO existing_count;

  IF existing_count > 0 THEN
    SELECT * INTO existing_journal
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals
    WHERE intent_id = requested_intent_id AND effect_id = requested_effect_id
    FOR SHARE;
    SELECT * INTO existing_tombstone
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones
    WHERE intent_id = requested_intent_id AND effect_id = requested_effect_id
    FOR SHARE;
    SELECT * INTO existing_transition
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations
    WHERE intent_id = requested_intent_id
    FOR SHARE;
    SELECT * INTO existing_outbox
    FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox
    WHERE intent_id = requested_intent_id AND effect_id = requested_effect_id
    FOR SHARE;

    IF existing_count IS DISTINCT FROM 4
       OR existing_journal.intent_id IS NULL
       OR existing_tombstone.effect_id IS NULL
       OR existing_transition.intent_id IS NULL
       OR existing_outbox.outbox_id IS NULL
       OR existing_journal.durable_intent_sha256 IS DISTINCT FROM
            requested_durable_intent_sha256
       OR existing_journal.locked_intent_sha256 IS DISTINCT FROM
            requested_locked_intent_sha256
       OR existing_journal.principal_id IS DISTINCT FROM requested_principal_id
       OR existing_journal.state_namespace IS DISTINCT FROM requested_state_namespace
       OR existing_journal.operation IS DISTINCT FROM requested_operation
       OR existing_journal.idempotency_key IS DISTINCT FROM requested_idempotency_key
       OR existing_journal.mutation_request_sha256 IS DISTINCT FROM
            requested_mutation_request_sha256
       OR existing_journal.endpoint_policy_sha256 IS DISTINCT FROM
            requested_endpoint_policy_sha256
       OR existing_journal.policy_revision IS DISTINCT FROM requested_policy_revision
       OR existing_journal.record_raw IS DISTINCT FROM requested_record_raw
       OR existing_journal.record_sha256 IS DISTINCT FROM requested_record_sha256
       OR existing_journal.verified_at IS DISTINCT FROM requested_verified_at
       OR existing_journal.valid_through IS DISTINCT FROM requested_valid_through
       OR existing_tombstone.record_sha256 IS DISTINCT FROM requested_record_sha256
       OR existing_tombstone.outcome_sha256 IS DISTINCT FROM
            existing_journal.outcome_sha256
       OR existing_transition.state_namespace IS DISTINCT FROM
            requested_state_namespace
       OR existing_transition.before_state_raw IS DISTINCT FROM
            requested_before_state_raw
       OR existing_transition.before_state_sha256 IS DISTINCT FROM
            requested_before_state_sha256
       OR existing_transition.after_state_raw IS DISTINCT FROM
            requested_after_state_raw
       OR existing_transition.after_state_sha256 IS DISTINCT FROM
            requested_after_state_sha256
       OR existing_transition.record_sha256 IS DISTINCT FROM requested_record_sha256
       OR existing_outbox.outbox_id IS DISTINCT FROM consumer.outbox_id
       OR existing_outbox.record_sha256 IS DISTINCT FROM requested_record_sha256
       OR existing_outbox.policy_revision IS DISTINCT FROM requested_policy_revision
       OR existing_outbox.before_state_sha256 IS DISTINCT FROM
            requested_before_state_sha256
       OR existing_outbox.after_state_sha256 IS DISTINCT FROM
            requested_after_state_sha256
       OR existing_outbox.payload_raw IS DISTINCT FROM consumer.payload_raw
       OR existing_outbox.payload_sha256 IS DISTINCT FROM consumer.payload_sha256 THEN
      RAISE EXCEPTION USING ERRCODE = 'P2201',
        MESSAGE = 'admission replay conflict';
    END IF;
    RETURN QUERY SELECT
      existing_journal.admitted_at,
      existing_journal.outcome_sha256::text;
    RETURN;
  END IF;

  IF authority.root_active IS NOT TRUE
     OR authority.effect_active IS NOT TRUE
     OR authority.root_policy_revision IS DISTINCT FROM requested_policy_revision
     OR authority.root_policy_sha256 IS DISTINCT FROM
          requested_endpoint_policy_sha256
     OR authority.effect_principal_id IS DISTINCT FROM requested_principal_id
     OR authority.effect_intent_id IS DISTINCT FROM requested_intent_id
     OR authority.effect_idempotency_key IS DISTINCT FROM requested_idempotency_key
     OR authority.effect_state_namespace IS DISTINCT FROM requested_state_namespace
     OR authority.effect_operation IS DISTINCT FROM requested_operation
     OR authority.effect_mutation_request_sha256 IS DISTINCT FROM
          requested_mutation_request_sha256
     OR authority.effect_policy_revision IS DISTINCT FROM requested_policy_revision
     OR authority.intent_effect_id IS DISTINCT FROM requested_effect_id
     OR authority.intent_principal_id IS DISTINCT FROM requested_principal_id
     OR authority.intent_state_namespace IS DISTINCT FROM requested_state_namespace
     OR authority.intent_operation IS DISTINCT FROM requested_operation
     OR authority.intent_idempotency_key IS DISTINCT FROM requested_idempotency_key
     OR authority.intent_mutation_request_sha256 IS DISTINCT FROM
          requested_mutation_request_sha256
     OR authority.intent_policy_revision IS DISTINCT FROM requested_policy_revision
     OR authority.intent_canonical_sha256 IS DISTINCT FROM
          requested_durable_intent_sha256
     OR authority.intent_observed_record_raw IS DISTINCT FROM requested_record_raw
     OR authority.intent_observed_record_sha256 IS DISTINCT FROM requested_record_sha256
     OR consumer.intent_id IS DISTINCT FROM requested_intent_id
     OR consumer.payload_sha256 IS DISTINCT FROM
          w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(consumer.payload_raw)
     OR authority.intent_phase IS DISTINCT FROM 'RESOLVE_ONLY' THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201',
      MESSAGE = 'admission authority mismatch';
  END IF;
  IF requested_record_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(requested_record_raw)
     OR requested_before_state_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(requested_before_state_raw)
     OR requested_after_state_sha256 IS DISTINCT FROM
       w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(requested_after_state_raw) THEN
    RAISE EXCEPTION USING ERRCODE = 'P2202',
      MESSAGE = 'admission raw digest mismatch';
  END IF;

  consume_at := pg_catalog.clock_timestamp();
  IF consume_at < requested_verified_at OR consume_at >= requested_valid_through THEN
    RAISE EXCEPTION USING ERRCODE = 'P2201',
      MESSAGE = 'admission validity interval closed';
  END IF;
  verified_text := pg_catalog.to_char(
    requested_verified_at AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );
  valid_through_text := pg_catalog.to_char(
    requested_valid_through AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );
  admitted_text := pg_catalog.to_char(
    consume_at AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );
  fields_raw := pg_catalog.convert_to(
    '{"Schema":' || pg_catalog.to_json(
      'w2cpay.finality-anchor-witness-consumption.v2'::text
    )::text
    || ',"IntentID":' || pg_catalog.to_json(requested_intent_id)::text
    || ',"DurableIntentSHA256":'
    || pg_catalog.to_json(requested_durable_intent_sha256)::text
    || ',"IntentSHA256":'
    || pg_catalog.to_json(requested_locked_intent_sha256)::text
    || ',"EffectID":' || pg_catalog.to_json(requested_effect_id)::text
    || ',"PrincipalID":' || pg_catalog.to_json(requested_principal_id)::text
    || ',"StateNamespace":'
    || pg_catalog.to_json(requested_state_namespace)::text
    || ',"Operation":' || pg_catalog.to_json(requested_operation)::text
    || ',"IdempotencyKey":'
    || pg_catalog.to_json(requested_idempotency_key)::text
    || ',"MutationRequestSHA256":'
    || pg_catalog.to_json(requested_mutation_request_sha256)::text
    || ',"WitnessEndpointPolicySHA256":'
    || pg_catalog.to_json(requested_endpoint_policy_sha256)::text
    || ',"WitnessPolicyRevision":' || requested_policy_revision::text
    || ',"RecordRaw":null,"RecordSHA256":'
    || pg_catalog.to_json(requested_record_sha256)::text
    || ',"BeforeStateRaw":null,"BeforeStateSHA256":'
    || pg_catalog.to_json(requested_before_state_sha256)::text
    || ',"AfterStateRaw":null,"AfterStateSHA256":'
    || pg_catalog.to_json(requested_after_state_sha256)::text
    || ',"OutboxID":' || pg_catalog.to_json(consumer.outbox_id)::text
    || ',"OutboxIntentID":'
    || pg_catalog.to_json(requested_intent_id)::text
    || ',"OutboxEffectID":'
    || pg_catalog.to_json(requested_effect_id)::text
    || ',"OutboxRecordSHA256":'
    || pg_catalog.to_json(requested_record_sha256)::text
    || ',"OutboxPolicyRevision":' || requested_policy_revision::text
    || ',"OutboxBeforeStateSHA256":'
    || pg_catalog.to_json(requested_before_state_sha256)::text
    || ',"OutboxAfterStateSHA256":'
    || pg_catalog.to_json(requested_after_state_sha256)::text
    || ',"OutboxPayloadRaw":null,"OutboxPayloadSHA256":'
    || pg_catalog.to_json(consumer.payload_sha256)::text
    || ',"VerifiedAt":' || pg_catalog.to_json(verified_text)::text
    || ',"ValidThrough":' || pg_catalog.to_json(valid_through_text)::text
    || ',"AdmittedAt":' || pg_catalog.to_json(admitted_text)::text
    || ',"OutcomeSHA256":""}',
    'UTF8'
  );
  computed_outcome :=
    w2cpay_finality_anchor_witness_intent_pg_v2._sha256_v2(
      pg_catalog.convert_to(
        'W2CPAY_FINALITY_ANCHOR_WITNESS_ADMISSION_V2',
        'UTF8'
      )
      || pg_catalog.int8send(pg_catalog.octet_length(pg_catalog.convert_to(
        'W2CPAY_FINALITY_ANCHOR_WITNESS_STORED_CONSUMPTION_V2',
        'UTF8'
      )))
      || pg_catalog.convert_to(
        'W2CPAY_FINALITY_ANCHOR_WITNESS_STORED_CONSUMPTION_V2',
        'UTF8'
      )
      || pg_catalog.int8send(pg_catalog.octet_length(fields_raw))
      || fields_raw
      || pg_catalog.int8send(pg_catalog.octet_length(requested_record_raw))
      || requested_record_raw
      || pg_catalog.int8send(pg_catalog.octet_length(requested_before_state_raw))
      || requested_before_state_raw
      || pg_catalog.int8send(pg_catalog.octet_length(requested_after_state_raw))
      || requested_after_state_raw
      || pg_catalog.int8send(pg_catalog.octet_length(consumer.payload_raw))
      || consumer.payload_raw
    );

  INSERT INTO
    w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals (
      intent_id,
      durable_intent_sha256,
      locked_intent_sha256,
      effect_id,
      principal_id,
      state_namespace,
      operation,
      idempotency_key,
      mutation_request_sha256,
      endpoint_policy_sha256,
      policy_revision,
      record_raw,
      record_sha256,
      verified_at,
      valid_through,
      admitted_at,
      outcome_sha256
    ) VALUES (
      requested_intent_id,
      requested_durable_intent_sha256,
      requested_locked_intent_sha256,
      requested_effect_id,
      requested_principal_id,
      requested_state_namespace,
      requested_operation,
      requested_idempotency_key,
      requested_mutation_request_sha256,
      requested_endpoint_policy_sha256,
      requested_policy_revision,
      requested_record_raw,
      requested_record_sha256,
      requested_verified_at,
      requested_valid_through,
      consume_at,
      computed_outcome
    );
  INSERT INTO
    w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones (
      effect_id,
      intent_id,
      record_sha256,
      outcome_sha256
    ) VALUES (
      requested_effect_id,
      requested_intent_id,
      requested_record_sha256,
      computed_outcome
    );
  INSERT INTO
    w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations (
      intent_id,
      state_namespace,
      before_state_raw,
      before_state_sha256,
      after_state_raw,
      after_state_sha256,
      record_sha256
    ) VALUES (
      requested_intent_id,
      requested_state_namespace,
      requested_before_state_raw,
      requested_before_state_sha256,
      requested_after_state_raw,
      requested_after_state_sha256,
      requested_record_sha256
    );
  INSERT INTO
    w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox (
      outbox_id,
      intent_id,
      effect_id,
      record_sha256,
      policy_revision,
      before_state_sha256,
      after_state_sha256,
      payload_raw,
      payload_sha256
    ) VALUES (
      consumer.outbox_id,
      requested_intent_id,
      requested_effect_id,
      requested_record_sha256,
      requested_policy_revision,
      requested_before_state_sha256,
      requested_after_state_sha256,
      consumer.payload_raw,
      consumer.payload_sha256
    );

  RETURN QUERY SELECT consume_at, computed_outcome;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_carrier_source_v1(text),
  w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_stored_consumption_source_v1(text),
  w2cpay_finality_anchor_witness_admission_pg_v2._load_exact_stored_consumption_v2(text, text, text, text, text, text, text, text, text, text, bigint, text, text),
  w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_v2(text, text, text, text, text, text, text, text, text, text, bigint, bytea, text, bytea, text, bytea, text, timestamp with time zone, timestamp with time zone)
FROM PUBLIC;

GRANT USAGE ON SCHEMA
  w2cpay_finality_anchor_witness_admission_pg_v2
TO w2cpay_fa_workflow_owner;

GRANT USAGE ON TYPE
  w2cpay_finality_anchor_witness_admission_pg_v2.stored_consumption_snapshot_v2
TO w2cpay_fa_workflow_owner;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_carrier_source_v1(text),
  w2cpay_finality_anchor_witness_admission_pg_v2._v28_exact_paid_stored_consumption_source_v1(text)
TO w2cpay_fa_workflow_owner;
