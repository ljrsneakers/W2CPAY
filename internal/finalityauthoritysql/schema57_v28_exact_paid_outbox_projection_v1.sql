-- Schema57 source unit: V28 exact-paid three-generation Outbox projection.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after schema57_v28_exact_paid_codec_v1.sql inside the
-- final drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_outbox_set_v1(
  p_detected_outbox_id uuid,
  p_confirming_outbox_id uuid,
  p_paid_outbox_id uuid,
  p_detected_event_id text,
  p_confirming_event_id text,
  p_paid_event_id text,
  p_invoice_id uuid,
  p_payment_id text,
  p_invoice_no text,
  p_order_id text,
  p_previous_invoice_version bigint,
  p_network text,
  p_asset text,
  p_token_contract text,
  p_address text,
  p_address_canonical bytea,
  p_expected_amount_atomic text,
  p_txid bytea,
  p_event_index integer,
  p_block_number bigint,
  p_block_timestamp timestamp with time zone,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  stage_sequence smallint,
  outbox_id uuid,
  event_id text,
  status text,
  event_type text,
  invoice_version bigint,
  payload_preimage bytea,
  payload_digest bytea,
  row_preimage bytea,
  row_digest bytea
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  outbox_ids uuid[] := ARRAY[p_detected_outbox_id, p_confirming_outbox_id, p_paid_outbox_id];
  event_ids text[] := ARRAY[p_detected_event_id, p_confirming_event_id, p_paid_event_id];
  statuses text[] := ARRAY['DETECTED', 'CONFIRMING', 'PAID'];
  event_types text[] := ARRAY['payment.detected', 'payment.confirming', 'payment.paid'];
  nonterminal_domains text[] := ARRAY[
    'W2CPAY_V28_EXACT_PAID_DETECTED_PAYLOAD_V1',
    'W2CPAY_V28_EXACT_PAID_CONFIRMING_PAYLOAD_V1'
  ];
  stage integer;
  version bigint;
  payload bytea;
  payload_sha bytea;
  logical_row bytea;
BEGIN
  IF p_detected_event_id !~ '^evt_[0-9a-f]{32}$'
    OR p_confirming_event_id !~ '^evt_[0-9a-f]{32}$'
    OR p_paid_event_id !~ '^evt_[0-9a-f]{32}$'
    OR pg_catalog.cardinality(ARRAY[p_detected_event_id, p_confirming_event_id, p_paid_event_id])
      <> (
        SELECT pg_catalog.count(DISTINCT value)
        FROM pg_catalog.unnest(ARRAY[p_detected_event_id, p_confirming_event_id, p_paid_event_id]) ids(value)
      )
    OR p_payment_id !~ '^pi_[0-7][0-9A-HJKMNP-TV-Z]{25}$'
    OR p_invoice_no !~ '^inv_[0-7][0-9A-HJKMNP-TV-Z]{25}$'
    OR pg_catalog.char_length(p_order_id) NOT BETWEEN 1 AND 128
    OR p_previous_invoice_version < 1
    OR p_previous_invoice_version > 9007199254740988
    OR p_network <> 'TRON'
    OR p_asset <> 'USDT'
    OR p_token_contract <> 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
    OR NOT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_tron_address_v1(
      p_address,
      p_address_canonical
    )
    OR p_expected_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR pg_catalog.octet_length(p_txid) <> 32
    OR p_event_index < 0
    OR p_block_number < 0
    OR p_block_timestamp < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_block_timestamp >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_block_timestamp > p_owner_time
    OR NOT (
      SELECT pg_catalog.count(DISTINCT identity) = 4
        AND pg_catalog.bool_and(
          w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(identity)
        )
      FROM pg_catalog.unnest(ARRAY[
        p_invoice_id,
        p_detected_outbox_id,
        p_confirming_outbox_id,
        p_paid_outbox_id
      ]) identities(identity)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid Outbox projection'
      USING ERRCODE = '22023';
  END IF;

  FOR stage IN 1..3 LOOP
    version := p_previous_invoice_version + stage;
    IF stage < 3 THEN
      payload :=
        w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
          pg_catalog.convert_to(nonterminal_domains[stage], 'UTF8') || pg_catalog.decode('00', 'hex')
        )
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(1::smallint)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_payment_id)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_invoice_no)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_order_id)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(statuses[stage])
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('EXACT')
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(version)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_network)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_asset)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_token_contract)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_address)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_amount_atomic)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_amount_atomic)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_txid)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(p_event_index)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(p_block_number)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_block_timestamp)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1();
    ELSE
      payload :=
        w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
          pg_catalog.convert_to('W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_FUNDING_FACT_V1', 'UTF8')
            || pg_catalog.decode('00', 'hex')
        )
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(1::smallint)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_payment_id)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_invoice_no)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_order_id)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('PAID')
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('EXACT')
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(version)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_network)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_asset)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_token_contract)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_address)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_amount_atomic)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_amount_atomic)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_txid)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(p_event_index)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(p_block_number)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_block_timestamp)
        || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time);
    END IF;

    payload_sha := w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(payload);
    logical_row :=
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
        pg_catalog.convert_to('W2CPAY_V28_EXACT_PAID_OUTBOX_ROW_V1', 'UTF8') || pg_catalog.decode('00', 'hex')
      )
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(statuses[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(outbox_ids[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(event_ids[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('INVOICE')
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_invoice_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(version)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(event_types[stage])
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(1::smallint)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(payload_sha)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time);

    RETURN QUERY SELECT
      stage::smallint,
      outbox_ids[stage],
      event_ids[stage],
      statuses[stage],
      event_types[stage],
      version,
      payload,
      payload_sha,
      logical_row,
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(logical_row);
  END LOOP;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_outbox_set_v1(
    uuid, uuid, uuid, text, text, text, uuid, text, text, text, bigint,
    text, text, text, text, bytea, text, bytea, integer, bigint,
    timestamp with time zone, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;
