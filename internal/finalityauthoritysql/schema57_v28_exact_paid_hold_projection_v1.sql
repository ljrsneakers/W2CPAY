-- Schema57 source unit: V28 exact-paid pristine fulfillment Hold projection.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after the codec and UUID validator inside the final
-- drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_hold_creation_v1(
  p_hold_id uuid,
  p_ack_id text,
  p_invoice_id uuid,
  p_merchant_id uuid,
  p_store_id uuid,
  p_paid_invoice_version bigint,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  ack_deadline timestamp with time zone,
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
  derived_ack_deadline timestamp with time zone := p_owner_time + INTERVAL '24 hours';
  row_preimage bytea;
BEGIN
  IF p_ack_id !~ '^fack_[0-9a-f]{64}$'
    OR p_paid_invoice_version < 1
    OR p_paid_invoice_version > 9007199254740991
    OR p_owner_time < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR derived_ack_deadline >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR NOT (
      SELECT pg_catalog.count(DISTINCT identity) = 4
        AND pg_catalog.bool_and(
          w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(identity)
        )
      FROM pg_catalog.unnest(ARRAY[
        p_hold_id,
        p_invoice_id,
        p_merchant_id,
        p_store_id
      ]) AS identities(identity)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid Hold creation projection'
      USING ERRCODE = '22023';
  END IF;

  row_preimage :=
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
      pg_catalog.convert_to('W2CPAY_V28_EXACT_PAID_HOLD_PENDING_CREATION_V1', 'UTF8')
        || pg_catalog.decode('00', 'hex')
    )
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_hold_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_ack_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_invoice_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_merchant_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_store_id)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(p_paid_invoice_version)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1('HOLD_PENDING')
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(derived_ack_deadline)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(1)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time)
    || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_owner_time);

  RETURN QUERY SELECT
    derived_ack_deadline,
    row_preimage,
    w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(row_preimage);
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_hold_creation_v1(
    uuid, text, uuid, uuid, uuid, bigint, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;
