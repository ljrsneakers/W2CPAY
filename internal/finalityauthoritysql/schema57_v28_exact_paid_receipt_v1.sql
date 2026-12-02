-- Schema57 source unit: V28 exact-paid permanent canonical receipt.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after all constituent projection functions inside the
-- final drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_receipt_v1(
  p_business_root_id text,
  p_effect_id bytea,
  p_intent_id text,
  p_durable_intent_sha256 bytea,
  p_mutation_request_sha256 bytea,
  p_protected_effect_payload_sha256 bytea,
  p_record_sha256 bytea,
  p_stored_consumption_outcome_sha256 bytea,
  p_consumed_fence_sha256 bytea,
  p_invoice_id uuid,
  p_invoice_no text,
  p_invoice_before_sha256 bytea,
  p_invoice_paid_sha256 bytea,
  p_previous_invoice_version bigint,
  p_allocation_id uuid,
  p_allocation_sha256 bytea,
  p_blockchain_transaction_id uuid,
  p_match_evidence_sha256 bytea,
  p_detected_history_id uuid,
  p_detected_history_sha256 bytea,
  p_confirming_history_id uuid,
  p_confirming_history_sha256 bytea,
  p_paid_history_id uuid,
  p_paid_history_sha256 bytea,
  p_detected_outbox_id uuid,
  p_detected_outbox_event_id text,
  p_detected_outbox_sha256 bytea,
  p_confirming_outbox_id uuid,
  p_confirming_outbox_event_id text,
  p_confirming_outbox_sha256 bytea,
  p_paid_outbox_id uuid,
  p_paid_outbox_event_id text,
  p_paid_outbox_sha256 bytea,
  p_paid_payload_sha256 bytea,
  p_fulfillment_hold_id uuid,
  p_fulfillment_ack_id text,
  p_fulfillment_hold_sha256 bytea,
  p_protected_consumer_outbox_id text,
  p_protected_consumer_outbox_payload_sha256 bytea,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  receipt_raw bytea,
  receipt_sha256 bytea
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  zero_digest constant bytea := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
  paid_at_text text;
  hold_deadline_text text;
  canonical_json text;
  canonical_raw bytea;
BEGIN
  IF p_business_root_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR p_intent_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR p_protected_consumer_outbox_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR p_invoice_no !~ '^inv_[0-9A-HJKMNP-TV-Z]{26}$'
    OR p_previous_invoice_version < 1
    OR p_previous_invoice_version > 9007199254740988
    OR p_detected_outbox_event_id !~ '^evt_[0-9a-f]{32}$'
    OR p_confirming_outbox_event_id !~ '^evt_[0-9a-f]{32}$'
    OR p_paid_outbox_event_id !~ '^evt_[0-9a-f]{32}$'
    OR p_fulfillment_ack_id !~ '^fack_[0-9a-f]{64}$'
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time + INTERVAL '24 hours' >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_invoice_before_sha256 = p_invoice_paid_sha256
    OR NOT (
      SELECT pg_catalog.count(value) = 20
        AND pg_catalog.bool_and(
          pg_catalog.octet_length(value) = 32 AND value <> zero_digest
        )
      FROM pg_catalog.unnest(ARRAY[
        p_effect_id,
        p_durable_intent_sha256,
        p_mutation_request_sha256,
        p_protected_effect_payload_sha256,
        p_record_sha256,
        p_stored_consumption_outcome_sha256,
        p_consumed_fence_sha256,
        p_invoice_before_sha256,
        p_invoice_paid_sha256,
        p_allocation_sha256,
        p_match_evidence_sha256,
        p_detected_history_sha256,
        p_confirming_history_sha256,
        p_paid_history_sha256,
        p_detected_outbox_sha256,
        p_confirming_outbox_sha256,
        p_paid_outbox_sha256,
        p_paid_payload_sha256,
        p_fulfillment_hold_sha256,
        p_protected_consumer_outbox_payload_sha256
      ]) digests(value)
    )
    OR NOT (
      SELECT pg_catalog.count(value) = 10
        AND pg_catalog.count(DISTINCT value) = 10
        AND pg_catalog.bool_and(
          w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(value)
        )
      FROM pg_catalog.unnest(ARRAY[
        p_invoice_id,
        p_allocation_id,
        p_blockchain_transaction_id,
        p_detected_history_id,
        p_confirming_history_id,
        p_paid_history_id,
        p_detected_outbox_id,
        p_confirming_outbox_id,
        p_paid_outbox_id,
        p_fulfillment_hold_id
      ]) identities(value)
    )
    OR pg_catalog.cardinality(ARRAY[
      p_detected_outbox_event_id,
      p_confirming_outbox_event_id,
      p_paid_outbox_event_id
    ]) <> (
      SELECT pg_catalog.count(DISTINCT value)
      FROM pg_catalog.unnest(ARRAY[
        p_detected_outbox_event_id,
        p_confirming_outbox_event_id,
        p_paid_outbox_event_id
      ]) event_ids(value)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid receipt projection'
      USING ERRCODE = '22023';
  END IF;

  paid_at_text := pg_catalog.to_char(
    p_owner_time AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );
  hold_deadline_text := pg_catalog.to_char(
    (p_owner_time + INTERVAL '24 hours') AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
  );

  canonical_json :=
    '{"schema":' || pg_catalog.to_json('w2cpay.finality-anchor-witness-v28-exact-paid-receipt.v1'::text)::text
    || ',"business_root_id":' || pg_catalog.to_json(p_business_root_id)::text
    || ',"effect_id":' || pg_catalog.to_json(pg_catalog.encode(p_effect_id, 'hex'))::text
    || ',"intent_id":' || pg_catalog.to_json(p_intent_id)::text
    || ',"durable_intent_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_durable_intent_sha256, 'hex'))::text
    || ',"mutation_request_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_mutation_request_sha256, 'hex'))::text
    || ',"protected_effect_payload_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_protected_effect_payload_sha256, 'hex'))::text
    || ',"record_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_record_sha256, 'hex'))::text
    || ',"stored_consumption_outcome_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_stored_consumption_outcome_sha256, 'hex'))::text
    || ',"consumed_fence_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_consumed_fence_sha256, 'hex'))::text
    || ',"operation_kind":' || pg_catalog.to_json('apply-v28-exact-paid-v1'::text)::text
    || ',"invoice_id":' || pg_catalog.to_json(p_invoice_id::text)::text
    || ',"invoice_no":' || pg_catalog.to_json(p_invoice_no)::text
    || ',"invoice_before_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_invoice_before_sha256, 'hex'))::text
    || ',"invoice_paid_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_invoice_paid_sha256, 'hex'))::text
    || ',"previous_invoice_version":' || p_previous_invoice_version::text
    || ',"detected_invoice_version":' || (p_previous_invoice_version + 1)::text
    || ',"confirming_invoice_version":' || (p_previous_invoice_version + 2)::text
    || ',"paid_invoice_version":' || (p_previous_invoice_version + 3)::text
    || ',"allocation_id":' || pg_catalog.to_json(p_allocation_id::text)::text
    || ',"allocation_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_allocation_sha256, 'hex'))::text
    || ',"blockchain_transaction_id":' || pg_catalog.to_json(p_blockchain_transaction_id::text)::text
    || ',"match_evidence_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_match_evidence_sha256, 'hex'))::text
    || ',"detected_history_id":' || pg_catalog.to_json(p_detected_history_id::text)::text
    || ',"detected_history_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_detected_history_sha256, 'hex'))::text
    || ',"confirming_history_id":' || pg_catalog.to_json(p_confirming_history_id::text)::text
    || ',"confirming_history_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_confirming_history_sha256, 'hex'))::text
    || ',"paid_history_id":' || pg_catalog.to_json(p_paid_history_id::text)::text
    || ',"paid_history_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_paid_history_sha256, 'hex'))::text
    || ',"detected_outbox_id":' || pg_catalog.to_json(p_detected_outbox_id::text)::text
    || ',"detected_outbox_event_id":' || pg_catalog.to_json(p_detected_outbox_event_id)::text
    || ',"detected_outbox_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_detected_outbox_sha256, 'hex'))::text
    || ',"confirming_outbox_id":' || pg_catalog.to_json(p_confirming_outbox_id::text)::text
    || ',"confirming_outbox_event_id":' || pg_catalog.to_json(p_confirming_outbox_event_id)::text
    || ',"confirming_outbox_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_confirming_outbox_sha256, 'hex'))::text
    || ',"paid_outbox_id":' || pg_catalog.to_json(p_paid_outbox_id::text)::text
    || ',"paid_outbox_event_id":' || pg_catalog.to_json(p_paid_outbox_event_id)::text
    || ',"paid_outbox_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_paid_outbox_sha256, 'hex'))::text
    || ',"paid_payload_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_paid_payload_sha256, 'hex'))::text
    || ',"fulfillment_hold_id":' || pg_catalog.to_json(p_fulfillment_hold_id::text)::text
    || ',"fulfillment_ack_id":' || pg_catalog.to_json(p_fulfillment_ack_id)::text
    || ',"fulfillment_hold_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_fulfillment_hold_sha256, 'hex'))::text
    || ',"fulfillment_hold_deadline":' || pg_catalog.to_json(hold_deadline_text)::text
    || ',"protected_consumer_outbox_id":' || pg_catalog.to_json(p_protected_consumer_outbox_id)::text
    || ',"protected_consumer_outbox_payload_sha256":' || pg_catalog.to_json(pg_catalog.encode(p_protected_consumer_outbox_payload_sha256, 'hex'))::text
    || ',"paid_at":' || pg_catalog.to_json(paid_at_text)::text
    || '}';
  canonical_raw := pg_catalog.convert_to(canonical_json, 'UTF8');
  IF pg_catalog.octet_length(canonical_raw) > 32768 THEN
    RAISE EXCEPTION 'invalid V28 exact-paid receipt projection'
      USING ERRCODE = '22023';
  END IF;

  RETURN QUERY SELECT
    canonical_raw,
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(canonical_raw);
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_receipt_v1(
    text, bytea, text, bytea, bytea, bytea, bytea, bytea, bytea,
    uuid, text, bytea, bytea, bigint, uuid, bytea, uuid, bytea,
    uuid, bytea, uuid, bytea, uuid, bytea,
    uuid, text, bytea, uuid, text, bytea, uuid, text, bytea, bytea,
    uuid, text, bytea, text, bytea, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;
