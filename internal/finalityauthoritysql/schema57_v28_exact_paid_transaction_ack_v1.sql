-- Schema57 source unit: exact transaction allocation state and protected ACK.
-- Both projections are owner-only inputs to the sole facade. They perform no
-- write and grant no runtime capability on their own.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_transaction_state_v1(
  p_transaction_id uuid,
  p_allocation_id uuid,
  p_txid bytea,
  p_event_index integer,
  p_amount_atomic text,
  p_transaction_status text,
  p_confirmation_status text,
  p_finality_status text,
  p_before_match_status text,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  transaction_id uuid,
  allocation_id uuid,
  previous_match_status text,
  allocated_match_status text,
  amount_atomic text,
  owner_time timestamp with time zone
)
LANGUAGE plpgsql
IMMUTABLE
STRICT
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
  IF p_transaction_id = p_allocation_id
    OR NOT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(
      p_transaction_id
    )
    OR NOT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(
      p_allocation_id
    )
    OR pg_catalog.octet_length(p_txid) <> 32
    OR p_event_index < 0
    OR p_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR p_transaction_status <> 'SUCCESS'
    OR p_confirmation_status <> 'CONFIRMED'
    OR p_finality_status <> 'SATISFIED'
    OR p_before_match_status <> 'UNMATCHED'
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid transaction state projection'
      USING ERRCODE = '22023';
  END IF;

  RETURN QUERY SELECT
    p_transaction_id,
    p_allocation_id,
    p_before_match_status,
    'ALLOCATED'::text,
    p_amount_atomic,
    p_owner_time;
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_consumer_ack_v1(
  p_outbox_id text,
  p_effect_id bytea,
  p_receipt_raw bytea,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  outbox_id text,
  effect_id text,
  receipt_sha256 text,
  acknowledged_at timestamp with time zone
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
BEGIN
  IF p_outbox_id !~ '^[a-z0-9][a-z0-9._:-]{2,127}$'
    OR pg_catalog.octet_length(p_effect_id) <> 32
    OR p_effect_id = zero_digest
    OR pg_catalog.octet_length(p_receipt_raw) NOT BETWEEN 2 AND 32768
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid consumer ACK projection'
      USING ERRCODE = '22023';
  END IF;

  RETURN QUERY SELECT
    p_outbox_id,
    pg_catalog.encode(p_effect_id, 'hex'),
    pg_catalog.encode(
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(
        p_receipt_raw
      ),
      'hex'
    ),
    p_owner_time;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_transaction_state_v1(
    uuid, uuid, bytea, integer, text, text, text, text, text,
    timestamp with time zone
  ),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_consumer_ack_v1(
    text, bytea, bytea, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;
