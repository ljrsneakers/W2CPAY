-- Schema57 source unit: V28 exact-paid PaymentIntent, Invoice, amount
-- Reservation and suffix-policy authority. Pricing currency remains separate
-- from payment network/asset throughout this lock family.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_intent_reservation_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint
)
RETURNS TABLE(
  chain_asset_id uuid,
  blockchain_transaction_id uuid,
  finality_decision_id uuid,
  wallet_id uuid,
  wallet_compliance_check_id uuid,
  store_id uuid,
  merchant_id uuid,
  payment_intent_id uuid,
  invoice_id uuid,
  reservation_id uuid,
  suffix_policy_id uuid,
  provider_group_ids uuid[],
  provider_ids uuid[],
  endpoint_ids uuid[],
  discovery_contract_version smallint,
  discovery_provenance_transaction_id uuid,
  discovery_aggregation_id uuid,
  discovery_promotion_id uuid,
  source_a_observation_id uuid,
  source_b_observation_id uuid,
  activation_attestation_id uuid,
  activation_request_id uuid,
  pricing_currency_id uuid,
  pricing_currency_code text,
  pricing_amount numeric,
  payment_network text,
  payment_asset text,
  base_payment_amount numeric,
  expected_payment_amount numeric,
  base_amount_atomic numeric,
  expected_amount_atomic numeric,
  invoice_status text,
  funding_outcome text,
  invoice_version bigint,
  reservation_reserved_at timestamptz,
  reservation_expires_at timestamptz,
  reservation_reuse_after timestamptz,
  suffix_policy_status text
)
LANGUAGE plpgsql
VOLATILE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  authority record;
  intent_row record;
  invoice_row record;
  reservation_row record;
  suffix_policy_row record;
BEGIN
  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_commerce_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  -- Families 22 and 23: the current PaymentIntent is locked before its
  -- protected Invoice, matching the frozen A12 authority order.
  SELECT
    intent_state.id,
    intent_state.merchant_id,
    intent_state.store_id,
    intent_state.pricing_currency_id,
    intent_state.pricing_currency_code,
    intent_state.pricing_amount,
    intent_state.current_invoice_id,
    intent_state.invoice_attempt_count
  INTO STRICT intent_row
  FROM payments.payment_intents AS intent_state
  WHERE intent_state.id = authority.payment_intent_id
  ORDER BY intent_state.id
  FOR UPDATE OF intent_state;

  SELECT
    invoice_state.id,
    invoice_state.payment_intent_id,
    invoice_state.merchant_id,
    invoice_state.store_id,
    invoice_state.wallet_id,
    invoice_state.chain_asset_id,
    invoice_state.network,
    invoice_state.asset,
    invoice_state.token_contract,
    invoice_state.asset_decimals,
    invoice_state.base_payment_amount,
    invoice_state.expected_payment_amount,
    invoice_state.received_payment_amount,
    invoice_state.confirmed_payment_amount,
    invoice_state.base_amount_atomic,
    invoice_state.expected_amount_atomic,
    invoice_state.received_amount_atomic,
    invoice_state.confirmed_amount_atomic,
    invoice_state.payment_address_canonical,
    invoice_state.status,
    invoice_state.funding_outcome,
    invoice_state.review_required,
    invoice_state.invoice_version,
    invoice_state.created_at,
    invoice_state.detected_at,
    invoice_state.paid_at,
    invoice_state.expires_at,
    invoice_state.expired_at,
    invoice_state.cancelled_at,
    invoice_state.matching_until,
    invoice_state.reuse_after
  INTO STRICT invoice_row
  FROM payments.invoices AS invoice_state
  WHERE invoice_state.id = p_invoice_id
  ORDER BY invoice_state.id
  FOR UPDATE OF invoice_state;

  -- Families 24 and 25: the locator-derived Reservation precedes its exact
  -- versioned Store/ChainAsset suffix policy.
  SELECT
    reservation_state.id,
    reservation_state.invoice_id,
    reservation_state.store_id,
    reservation_state.wallet_id,
    reservation_state.chain_asset_id,
    reservation_state.base_amount_atomic,
    reservation_state.expected_amount_atomic,
    reservation_state.base_bucket_id,
    reservation_state.suffix_config_version,
    reservation_state.suffix_units,
    reservation_state.suffix_scale,
    reservation_state.reserved_at,
    reservation_state.expires_at,
    reservation_state.reuse_after,
    reservation_state.released_at,
    reservation_state.release_reason
  INTO STRICT reservation_row
  FROM payments.invoice_amount_reservations AS reservation_state
  WHERE reservation_state.id = authority.reservation_id
  ORDER BY reservation_state.id
  FOR UPDATE OF reservation_state;

  SELECT
    suffix_policy.id,
    suffix_policy.store_id,
    suffix_policy.chain_asset_id,
    suffix_policy.config_version,
    suffix_policy.suffix_min_atomic,
    suffix_policy.suffix_max_atomic,
    suffix_policy.suffix_step_atomic,
    suffix_policy.soft_limit,
    suffix_policy.hard_limit,
    suffix_policy.status
  INTO STRICT suffix_policy_row
  FROM payments.store_amount_suffix_policies AS suffix_policy
  WHERE suffix_policy.store_id = reservation_row.store_id
    AND suffix_policy.chain_asset_id = reservation_row.chain_asset_id
    AND suffix_policy.config_version = reservation_row.suffix_config_version
  ORDER BY suffix_policy.id
  FOR SHARE OF suffix_policy;

  IF intent_row.id <> authority.payment_intent_id
    OR intent_row.merchant_id <> authority.merchant_id
    OR intent_row.store_id <> authority.store_id
    OR intent_row.current_invoice_id <> p_invoice_id
    OR intent_row.pricing_currency_id <> authority.pricing_currency_id
    OR intent_row.pricing_amount <= 0
    OR intent_row.invoice_attempt_count < 1
    OR invoice_row.id <> p_invoice_id
    OR invoice_row.payment_intent_id <> intent_row.id
    OR invoice_row.merchant_id <> authority.merchant_id
    OR invoice_row.store_id <> authority.store_id
    OR invoice_row.wallet_id <> authority.wallet_id
    OR invoice_row.chain_asset_id <> authority.chain_asset_id
    OR invoice_row.network <> authority.wallet_network
    OR invoice_row.asset <> authority.wallet_asset
    OR invoice_row.token_contract = ''
    OR invoice_row.asset_decimals NOT BETWEEN 0 AND 18
    OR invoice_row.payment_address_canonical <>
      authority.wallet_address_canonical
    OR invoice_row.base_payment_amount <= 0
    OR invoice_row.expected_payment_amount <= 0
    OR invoice_row.received_payment_amount <> 0
    OR invoice_row.confirmed_payment_amount <> 0
    OR invoice_row.base_amount_atomic <= 0
    OR invoice_row.expected_amount_atomic <= 0
    OR invoice_row.received_amount_atomic <> 0
    OR invoice_row.confirmed_amount_atomic <> 0
    OR invoice_row.status <> 'PENDING'
    OR invoice_row.funding_outcome <> 'NONE'
    OR invoice_row.review_required
    OR invoice_row.invoice_version <> p_expected_invoice_version
    OR invoice_row.detected_at IS NOT NULL
    OR invoice_row.paid_at IS NOT NULL
    OR invoice_row.expired_at IS NOT NULL
    OR invoice_row.cancelled_at IS NOT NULL
    OR invoice_row.expires_at <= invoice_row.created_at
    OR invoice_row.matching_until < invoice_row.expires_at
    OR invoice_row.reuse_after < invoice_row.expires_at
    OR reservation_row.id <> authority.reservation_id
    OR reservation_row.invoice_id <> invoice_row.id
    OR reservation_row.store_id <> authority.store_id
    OR reservation_row.wallet_id <> authority.wallet_id
    OR reservation_row.chain_asset_id <> authority.chain_asset_id
    OR reservation_row.base_amount_atomic <> invoice_row.base_amount_atomic
    OR reservation_row.expected_amount_atomic <>
      invoice_row.expected_amount_atomic
    OR reservation_row.base_amount_atomic <= 0
    OR reservation_row.expected_amount_atomic <= 0
    OR reservation_row.base_bucket_id IS NULL
    OR reservation_row.suffix_config_version < 1
    OR reservation_row.suffix_units < 0
    OR reservation_row.suffix_scale NOT BETWEEN 0 AND 18
    OR reservation_row.expires_at < reservation_row.reserved_at
    OR reservation_row.reuse_after < reservation_row.expires_at
    OR reservation_row.released_at IS NOT NULL
    OR reservation_row.release_reason IS NOT NULL
    OR suffix_policy_row.store_id <> reservation_row.store_id
    OR suffix_policy_row.chain_asset_id <> reservation_row.chain_asset_id
    OR suffix_policy_row.config_version <>
      reservation_row.suffix_config_version
    OR suffix_policy_row.suffix_min_atomic < 1
    OR suffix_policy_row.suffix_max_atomic <
      suffix_policy_row.suffix_min_atomic
    OR suffix_policy_row.suffix_step_atomic < 1
    OR suffix_policy_row.soft_limit < 1
    OR suffix_policy_row.hard_limit < suffix_policy_row.soft_limit
    OR suffix_policy_row.status <> 'ACTIVE'
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid intent reservation authority'
      USING ERRCODE = 'P2300';
  END IF;

  RETURN QUERY SELECT
    authority.chain_asset_id,
    authority.blockchain_transaction_id,
    authority.finality_decision_id,
    authority.wallet_id,
    authority.wallet_compliance_check_id,
    authority.store_id,
    authority.merchant_id,
    authority.payment_intent_id,
    invoice_row.id,
    authority.reservation_id,
    suffix_policy_row.id,
    authority.provider_group_ids,
    authority.provider_ids,
    authority.endpoint_ids,
    authority.discovery_contract_version,
    authority.discovery_provenance_transaction_id,
    authority.discovery_aggregation_id,
    authority.discovery_promotion_id,
    authority.source_a_observation_id,
    authority.source_b_observation_id,
    authority.activation_attestation_id,
    authority.activation_request_id,
    intent_row.pricing_currency_id,
    intent_row.pricing_currency_code::text,
    intent_row.pricing_amount,
    invoice_row.network::text,
    invoice_row.asset::text,
    invoice_row.base_payment_amount,
    invoice_row.expected_payment_amount,
    invoice_row.base_amount_atomic,
    invoice_row.expected_amount_atomic,
    invoice_row.status::text,
    invoice_row.funding_outcome::text,
    invoice_row.invoice_version,
    reservation_row.reserved_at,
    reservation_row.expires_at,
    reservation_row.reuse_after,
    suffix_policy_row.status::text;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_intent_reservation_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant, no clock decision and no Schema54 mutation.
