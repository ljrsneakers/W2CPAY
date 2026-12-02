-- Schema57 source unit: V28 exact-paid three-row History projection.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after schema57_v28_exact_paid_codec_v1.sql inside the
-- final drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_history_set_v1(
  p_detected_history_id uuid,
  p_confirming_history_id uuid,
  p_paid_history_id uuid,
  p_invoice_id uuid,
  p_predecessor_status text,
  p_previous_invoice_version bigint,
  p_allocation_id uuid,
  p_blockchain_transaction_id uuid,
  p_finality_decision_id uuid,
  p_discovery_batch_id uuid,
  p_wallet_compliance_check_id uuid,
  p_amount_atomic text,
  p_txid bytea,
  p_event_index integer,
  p_block_number bigint,
  p_block_timestamp timestamp with time zone,
  p_transaction_first_seen_at timestamp with time zone,
  p_invoice_expires_at timestamp with time zone,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  stage_sequence smallint,
  history_id uuid,
  from_status text,
  to_status text,
  invoice_version bigint,
  reason_code text,
  delayed_detection boolean,
  preimage bytea,
  digest bytea
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  history_ids uuid[] := ARRAY[
    p_detected_history_id,
    p_confirming_history_id,
    p_paid_history_id
  ];
  from_states text[] := ARRAY[p_predecessor_status, 'DETECTED', 'CONFIRMING'];
  to_states text[] := ARRAY['DETECTED', 'CONFIRMING', 'PAID'];
  reason_codes text[] := ARRAY[
    'V28_FINALIZED_EXACT_DETECTED',
    'V28_FINALIZED_EXACT_CONFIRMING',
    'V28_FINALIZED_EXACT_PAID'
  ];
  delayed boolean;
  stage integer;
  row_preimage bytea;
BEGIN
  IF p_predecessor_status NOT IN ('PENDING', 'EXPIRED')
    OR p_previous_invoice_version < 1
    OR p_previous_invoice_version > 9007199254740988
    OR p_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR pg_catalog.octet_length(p_txid) <> 32
    OR p_event_index < 0
    OR p_block_number < 0
    OR p_block_timestamp < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_block_timestamp >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_transaction_first_seen_at < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_transaction_first_seen_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_invoice_expires_at < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_invoice_expires_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_block_timestamp > p_transaction_first_seen_at
    OR p_transaction_first_seen_at > p_owner_time
    OR p_block_timestamp > p_owner_time
    OR NOT (
      SELECT (
          pg_catalog.count(DISTINCT identity) = 9
          OR (
            pg_catalog.count(DISTINCT identity) = 8
            AND p_discovery_batch_id = p_blockchain_transaction_id
          )
        )
        AND pg_catalog.bool_and(
          w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(identity)
        )
      FROM pg_catalog.unnest(ARRAY[
        p_detected_history_id,
        p_confirming_history_id,
        p_paid_history_id,
        p_invoice_id,
        p_allocation_id,
        p_blockchain_transaction_id,
        p_finality_decision_id,
        p_discovery_batch_id,
        p_wallet_compliance_check_id
      ]) AS identities(identity)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid History projection'
      USING ERRCODE = '22023';
  END IF;

  delayed := p_predecessor_status = 'EXPIRED'
    OR p_transaction_first_seen_at > p_invoice_expires_at;

  FOR stage IN 1..3 LOOP
    row_preimage :=
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
        pg_catalog.convert_to('W2CPAY_V28_EXACT_PAID_HISTORY_ROW_V1', 'UTF8')
          || pg_catalog.decode('00', 'hex')
      )
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(to_states[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(history_ids[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_invoice_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(from_states[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(to_states[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(
        p_previous_invoice_version + stage
      )
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('CHAIN_EVENT')
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_blockchain_transaction_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('SYSTEM')
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(reason_codes[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(1::smallint)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_allocation_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_blockchain_transaction_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_finality_decision_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_discovery_batch_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_wallet_compliance_check_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_amount_atomic)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_txid)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(p_event_index)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(p_block_number)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_block_timestamp)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_bool_v1(delayed)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time);

    RETURN QUERY SELECT
      stage::smallint,
      history_ids[stage],
      from_states[stage],
      to_states[stage],
      p_previous_invoice_version + stage,
      reason_codes[stage],
      delayed,
      row_preimage,
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(row_preimage);
  END LOOP;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_history_set_v1(
    uuid, uuid, uuid, uuid, text, bigint, uuid, uuid, uuid, uuid, uuid,
    text, bytea, integer, bigint, timestamp with time zone,
    timestamp with time zone, timestamp with time zone, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;
