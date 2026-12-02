-- Schema57 source unit: V28 exact-paid locked Invoice before/paid projection.
-- This file is source-reviewed independently and is not a migration include.
-- It must be installed after schema57_v28_exact_paid_codec_v1.sql inside the
-- final drained 000057 transaction. Runtime roles receive no direct access.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_invoice_pair_v1(
  p_invoice_id uuid,
  p_invoice_no text,
  p_payment_intent_id uuid,
  p_attempt_no integer,
  p_supersedes_invoice_id uuid,
  p_reissue_reason text,
  p_merchant_id uuid,
  p_store_id uuid,
  p_wallet_id uuid,
  p_chain_asset_id uuid,
  p_network text,
  p_asset text,
  p_token_contract text,
  p_asset_decimals smallint,
  p_base_payment_amount text,
  p_expected_payment_amount text,
  p_before_received_payment_amount text,
  p_before_confirmed_payment_amount text,
  p_base_amount_atomic text,
  p_expected_amount_atomic text,
  p_before_received_amount_atomic text,
  p_before_confirmed_amount_atomic text,
  p_payment_address text,
  p_payment_address_canonical bytea,
  p_exchange_rate_quote_id uuid,
  p_exchange_rate text,
  p_rate_source text,
  p_quote_valid_until_at_creation timestamp with time zone,
  p_before_status text,
  p_before_funding_outcome text,
  p_before_review_required boolean,
  p_before_invoice_version bigint,
  p_created_at timestamp with time zone,
  p_before_detected_at timestamp with time zone,
  p_before_paid_at timestamp with time zone,
  p_expires_at timestamp with time zone,
  p_expired_at timestamp with time zone,
  p_cancelled_at timestamp with time zone,
  p_matching_until timestamp with time zone,
  p_reuse_after timestamp with time zone,
  p_before_updated_at timestamp with time zone,
  p_owner_time timestamp with time zone
)
RETURNS TABLE(
  stage_sequence smallint,
  status text,
  invoice_version bigint,
  preimage bytea,
  digest bytea
)
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
  stage integer;
  snapshot_domain text;
  snapshot_received_payment_amount text;
  snapshot_confirmed_payment_amount text;
  snapshot_received_amount_atomic text;
  snapshot_confirmed_amount_atomic text;
  snapshot_status text;
  snapshot_funding_outcome text;
  snapshot_invoice_version bigint;
  snapshot_detected_at timestamp with time zone;
  snapshot_paid_at timestamp with time zone;
  snapshot_updated_at timestamp with time zone;
  row_preimage bytea;
BEGIN
  IF p_invoice_id IS NULL
    OR p_invoice_no IS NULL
    OR p_payment_intent_id IS NULL
    OR p_attempt_no IS NULL
    OR p_merchant_id IS NULL
    OR p_store_id IS NULL
    OR p_wallet_id IS NULL
    OR p_chain_asset_id IS NULL
    OR p_network IS NULL
    OR p_asset IS NULL
    OR p_token_contract IS NULL
    OR p_asset_decimals IS NULL
    OR p_base_payment_amount IS NULL
    OR p_expected_payment_amount IS NULL
    OR p_before_received_payment_amount IS NULL
    OR p_before_confirmed_payment_amount IS NULL
    OR p_base_amount_atomic IS NULL
    OR p_expected_amount_atomic IS NULL
    OR p_before_received_amount_atomic IS NULL
    OR p_before_confirmed_amount_atomic IS NULL
    OR p_payment_address IS NULL
    OR p_payment_address_canonical IS NULL
    OR p_exchange_rate_quote_id IS NULL
    OR p_exchange_rate IS NULL
    OR p_rate_source IS NULL
    OR p_quote_valid_until_at_creation IS NULL
    OR p_before_status IS NULL
    OR p_before_funding_outcome IS NULL
    OR p_before_review_required IS NULL
    OR p_before_invoice_version IS NULL
    OR p_created_at IS NULL
    OR p_expires_at IS NULL
    OR p_matching_until IS NULL
    OR p_reuse_after IS NULL
    OR p_before_updated_at IS NULL
    OR p_owner_time IS NULL
    OR p_invoice_no !~ '^inv_[0-7][0-9A-HJKMNP-TV-Z]{25}$'
    OR p_attempt_no < 1
    OR NOT (
      (p_attempt_no = 1 AND p_supersedes_invoice_id IS NULL AND p_reissue_reason IS NULL)
      OR (
        p_attempt_no > 1
        AND p_supersedes_invoice_id IS NOT NULL
        AND p_reissue_reason IS NOT NULL
        AND w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(
          p_supersedes_invoice_id
        )
        AND pg_catalog.char_length(p_reissue_reason) BETWEEN 8 AND 1000
      )
    )
    OR p_network <> 'TRON'
    OR p_asset <> 'USDT'
    OR p_token_contract <> 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
    OR p_asset_decimals <> 6
    OR p_base_payment_amount !~ '^(0|[1-9][0-9]{0,19})\.[0-9]{18}$'
    OR p_base_payment_amount = '0.000000000000000000'
    OR p_expected_payment_amount !~ '^(0|[1-9][0-9]{0,19})\.[0-9]{18}$'
    OR p_expected_payment_amount = '0.000000000000000000'
    OR p_before_received_payment_amount <> '0.000000000000000000'
    OR p_before_confirmed_payment_amount <> '0.000000000000000000'
    OR p_base_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR p_expected_amount_atomic !~ '^[1-9][0-9]{0,77}$'
    OR p_before_received_amount_atomic <> '0'
    OR p_before_confirmed_amount_atomic <> '0'
    OR NOT w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_tron_address_v1(
      p_payment_address,
      p_payment_address_canonical
    )
    OR p_exchange_rate !~ '^(0|[1-9][0-9]{0,19})\.[0-9]{18}$'
    OR p_exchange_rate = '0.000000000000000000'
    OR pg_catalog.char_length(p_rate_source) NOT BETWEEN 1 AND 80
    OR p_before_status NOT IN ('PENDING', 'EXPIRED')
    OR p_before_funding_outcome <> 'NONE'
    OR p_before_review_required
    OR p_before_invoice_version < 1
    OR p_before_invoice_version > 9007199254740988
    OR p_before_detected_at IS NOT NULL
    OR p_before_paid_at IS NOT NULL
    OR p_created_at < '0001-01-01 00:00:00+00'::timestamp with time zone
    OR p_created_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_quote_valid_until_at_creation < p_created_at
    OR p_quote_valid_until_at_creation >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_expires_at <= p_created_at
    OR p_expires_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR (p_expired_at IS NOT NULL AND (
      p_expired_at < '0001-01-01 00:00:00+00'::timestamp with time zone
      OR p_expired_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    ))
    OR (p_cancelled_at IS NOT NULL AND (
      p_cancelled_at < '0001-01-01 00:00:00+00'::timestamp with time zone
      OR p_cancelled_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    ))
    OR p_matching_until < p_expires_at
    OR p_matching_until >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_reuse_after < p_matching_until
    OR p_reuse_after >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_before_updated_at < p_created_at
    OR p_before_updated_at >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR p_owner_time < p_created_at
    OR p_owner_time >= '10000-01-01 00:00:00+00'::timestamp with time zone
    OR NOT (
      SELECT pg_catalog.bool_and(
        w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_valid_uuid_v1(identity)
      )
      FROM pg_catalog.unnest(ARRAY[
        p_invoice_id,
        p_payment_intent_id,
        p_merchant_id,
        p_store_id,
        p_wallet_id,
        p_chain_asset_id,
        p_exchange_rate_quote_id
      ]) AS identities(identity)
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid Invoice pair projection'
      USING ERRCODE = '22023';
  END IF;

  FOR stage IN 1..2 LOOP
    IF stage = 1 THEN
      snapshot_domain := 'W2CPAY_V28_EXACT_PAID_INVOICE_BEFORE_V1';
      snapshot_received_payment_amount := p_before_received_payment_amount;
      snapshot_confirmed_payment_amount := p_before_confirmed_payment_amount;
      snapshot_received_amount_atomic := p_before_received_amount_atomic;
      snapshot_confirmed_amount_atomic := p_before_confirmed_amount_atomic;
      snapshot_status := p_before_status;
      snapshot_funding_outcome := p_before_funding_outcome;
      snapshot_invoice_version := p_before_invoice_version;
      snapshot_detected_at := p_before_detected_at;
      snapshot_paid_at := p_before_paid_at;
      snapshot_updated_at := p_before_updated_at;
    ELSE
      snapshot_domain := 'W2CPAY_V28_EXACT_PAID_INVOICE_PAID_V1';
      snapshot_received_payment_amount := p_expected_payment_amount;
      snapshot_confirmed_payment_amount := p_expected_payment_amount;
      snapshot_received_amount_atomic := p_expected_amount_atomic;
      snapshot_confirmed_amount_atomic := p_expected_amount_atomic;
      snapshot_status := 'PAID';
      snapshot_funding_outcome := 'EXACT';
      snapshot_invoice_version := p_before_invoice_version + 3;
      snapshot_detected_at := p_owner_time;
      snapshot_paid_at := p_owner_time;
      snapshot_updated_at := p_owner_time;
    END IF;

    row_preimage :=
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(
        pg_catalog.convert_to(snapshot_domain, 'UTF8') || pg_catalog.decode('00', 'hex')
      )
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_invoice_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_invoice_no)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_payment_intent_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int32_v1(p_attempt_no)
      || CASE WHEN p_supersedes_invoice_id IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_supersedes_invoice_id)
      END
      || CASE WHEN p_reissue_reason IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_reissue_reason)
      END
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_merchant_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_store_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_wallet_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_chain_asset_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_network)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_asset)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_token_contract)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int16_v1(p_asset_decimals)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_base_payment_amount)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_payment_amount)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_received_payment_amount)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_confirmed_payment_amount)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_base_amount_atomic)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_expected_amount_atomic)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_received_amount_atomic)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_confirmed_amount_atomic)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_payment_address)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_field_v1(p_payment_address_canonical)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_uuid_v1(p_exchange_rate_quote_id)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_exchange_rate)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(p_rate_source)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_quote_valid_until_at_creation)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_status)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_text_v1(snapshot_funding_outcome)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_bool_v1(false)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_int64_v1(snapshot_invoice_version)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_created_at)
      || CASE WHEN snapshot_detected_at IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(snapshot_detected_at)
      END
      || CASE WHEN snapshot_paid_at IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(snapshot_paid_at)
      END
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_expires_at)
      || CASE WHEN p_expired_at IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_expired_at)
      END
      || CASE WHEN p_cancelled_at IS NULL
        THEN w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_null_v1()
        ELSE w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_cancelled_at)
      END
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_matching_until)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(p_reuse_after)
      || w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_timestamp_v1(snapshot_updated_at);

    RETURN QUERY SELECT
      stage::smallint,
      snapshot_status,
      snapshot_invoice_version,
      row_preimage,
      w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_digest_v1(row_preimage);
  END LOOP;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._v28_exact_paid_invoice_pair_v1(
    uuid, text, uuid, integer, uuid, text, uuid, uuid, uuid, uuid,
    text, text, text, smallint, text, text, text, text, text, text,
    text, text, text, bytea, uuid, text, text, timestamp with time zone,
    text, text, boolean, bigint, timestamp with time zone,
    timestamp with time zone, timestamp with time zone, timestamp with time zone,
    timestamp with time zone, timestamp with time zone, timestamp with time zone,
    timestamp with time zone, timestamp with time zone, timestamp with time zone
  )
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;
