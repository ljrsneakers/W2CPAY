-- Schema57 source unit: frozen V28 exact-paid Allocation row projection.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after schema57_v28_exact_paid_codec_v1.sql inside the
-- final drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_allocation_v1(
  p_allocation_id uuid,
  p_invoice_id uuid,
  p_blockchain_transaction_id uuid,
  p_txid bytea,
  p_event_index integer,
  p_allocated_amount_atomic text,
  p_transaction_amount_atomic text,
  p_reservation_id uuid,
  p_discovery_batch_id uuid,
  p_finality_decision_id uuid,
  p_wallet_compliance_check_id uuid,
  p_match_evidence_sha256 bytea,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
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
  row_preimage bytea;
BEGIN
  IF p_allocated_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR p_transaction_amount_atomic <> p_allocated_amount_atomic
    OR pg_catalog.octet_length(p_txid) <> 32
    OR p_event_index < 0
    OR pg_catalog.octet_length(p_match_evidence_sha256) <> 32
    OR p_match_evidence_sha256 = pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR NOT (
      SELECT pg_catalog.bool_and(
        w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(identity)
      )
      FROM pg_catalog.unnest(ARRAY[
        p_allocation_id,
        p_invoice_id,
        p_blockchain_transaction_id,
        p_reservation_id,
        p_discovery_batch_id,
        p_finality_decision_id,
        p_wallet_compliance_check_id
      ]) AS identities(identity)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid Allocation projection'
      USING ERRCODE = '22023';
  END IF;

  row_preimage :=
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
      pg_catalog.convert_to('W2CPAY_SCHEMA56_ALLOCATION_PROJECTION_V1', 'UTF8')
        || pg_catalog.decode('00', 'hex')
    )
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_allocation_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_invoice_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_blockchain_transaction_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('TRON')
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_txid)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(p_event_index)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_allocated_amount_atomic)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('EXACT_AMOUNT')
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('CONFIRMED')
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(1::smallint)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_reservation_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_discovery_batch_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_finality_decision_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_wallet_compliance_check_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_match_evidence_sha256)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time);

  RETURN QUERY SELECT
    row_preimage,
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(row_preimage);
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_allocation_v1(
    uuid, uuid, uuid, bytea, integer, text, text, uuid, uuid, uuid, uuid,
    bytea, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;
