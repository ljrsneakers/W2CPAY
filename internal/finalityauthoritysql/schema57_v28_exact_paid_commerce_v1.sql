-- Schema57 source unit: V28 exact-paid Wallet, latest Compliance,
-- StoreWallet, Store and Merchant authority. Eligibility time is deliberately
-- deferred to the single post-lock owner clock; this unit locks and validates
-- only structural and state bindings.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_commerce_v1(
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
  reservation_id uuid,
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
  wallet_status text,
  wallet_health_status text,
  wallet_ownership_status text,
  wallet_compliance_status text,
  compliance_result text,
  compliance_checked_at timestamptz,
  compliance_valid_until timestamptz,
  store_wallet_status text,
  store_status text,
  merchant_status text,
  pricing_currency_id uuid,
  wallet_network text,
  wallet_asset text,
  wallet_address_canonical bytea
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
  wallet_row record;
  compliance_row record;
  store_wallet_row record;
  store_row record;
  merchant_row record;
BEGIN
  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_observation_activation_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  -- Family 17: the Wallet is the next exclusive money-side authority lock.
  SELECT
    wallet_state.id,
    wallet_state.merchant_id,
    wallet_state.chain_asset_id,
    wallet_state.network,
    wallet_state.asset,
    wallet_state.address_canonical,
    wallet_state.status,
    wallet_state.health_status,
    wallet_state.ownership_status,
    wallet_state.ownership_verified_at,
    wallet_state.compliance_status,
    wallet_state.compliance_checked_at,
    wallet_state.compliance_valid_until,
    wallet_state.quarantined_at,
    wallet_state.version
  INTO STRICT wallet_row
  FROM wallet.wallets AS wallet_state
  WHERE wallet_state.id = authority.wallet_id
  ORDER BY wallet_state.id
  FOR UPDATE OF wallet_state;

  -- Family 18: select the latest check exactly as the frozen A11 contract,
  -- then prove it is the protected locator's unique check.
  SELECT
    compliance_check.id,
    compliance_check.wallet_id,
    compliance_check.check_type,
    compliance_check.result,
    compliance_check.evidence_hash,
    compliance_check.checked_at,
    compliance_check.valid_until,
    compliance_check.error_code
  INTO STRICT compliance_row
  FROM wallet.wallet_compliance_checks AS compliance_check
  WHERE compliance_check.wallet_id = wallet_row.id
  ORDER BY compliance_check.checked_at DESC, compliance_check.id DESC
  LIMIT 1
  FOR SHARE OF compliance_check;

  -- Family 19: SHARE is intentional; it remains compatible with admission's
  -- Merchant/Store/Wallet ordering and avoids a Store/Wallet wait cycle.
  SELECT
    store_wallet.store_id,
    store_wallet.wallet_id,
    store_wallet.status
  INTO STRICT store_wallet_row
  FROM wallet.store_wallets AS store_wallet
  WHERE store_wallet.store_id = authority.store_id
    AND store_wallet.wallet_id = authority.wallet_id
  ORDER BY store_wallet.store_id, store_wallet.wallet_id
  FOR SHARE OF store_wallet;

  -- Families 20 and 21.
  SELECT
    store_state.id,
    store_state.merchant_id,
    store_state.status,
    store_state.default_pricing_currency_id,
    store_state.matching_mode,
    store_state.version
  INTO STRICT store_row
  FROM merchant.stores AS store_state
  WHERE store_state.id = authority.store_id
  ORDER BY store_state.id
  FOR SHARE OF store_state;

  SELECT
    merchant_state.id,
    merchant_state.status,
    merchant_state.default_pricing_currency_id,
    merchant_state.version
  INTO STRICT merchant_row
  FROM merchant.merchants AS merchant_state
  WHERE merchant_state.id = authority.merchant_id
  ORDER BY merchant_state.id
  FOR SHARE OF merchant_state;

  IF wallet_row.id <> authority.wallet_id
    OR wallet_row.chain_asset_id <> authority.chain_asset_id
    OR wallet_row.merchant_id <> authority.merchant_id
    OR wallet_row.network <> 'TRON'
    OR wallet_row.status <> 'ACTIVE'
    OR wallet_row.health_status <> 'HEALTHY'
    OR wallet_row.ownership_status <> 'VERIFIED'
    OR wallet_row.ownership_verified_at IS NULL
    OR wallet_row.compliance_status <> 'CLEAR'
    OR wallet_row.compliance_checked_at IS NULL
    OR wallet_row.compliance_valid_until IS NULL
    OR wallet_row.quarantined_at IS NOT NULL
    OR wallet_row.version < 1
    OR pg_catalog.octet_length(wallet_row.address_canonical) < 1
    OR compliance_row.id <> authority.wallet_compliance_check_id
    OR compliance_row.wallet_id <> wallet_row.id
    OR compliance_row.check_type <> 'TETHER_BLACKLIST'
    OR compliance_row.result <> 'CLEAR'
    OR compliance_row.error_code IS NOT NULL
    OR pg_catalog.octet_length(compliance_row.evidence_hash) <> 32
    OR compliance_row.valid_until <= compliance_row.checked_at
    OR store_wallet_row.store_id <> authority.store_id
    OR store_wallet_row.wallet_id <> authority.wallet_id
    OR store_wallet_row.status <> 'ACTIVE'
    OR store_row.id <> authority.store_id
    OR store_row.merchant_id <> authority.merchant_id
    OR store_row.status <> 'ACTIVE'
    OR store_row.matching_mode <> 'SHARED_EXACT'
    OR store_row.version < 1
    OR merchant_row.id <> authority.merchant_id
    OR merchant_row.status <> 'ACTIVE'
    OR merchant_row.version < 1
    OR merchant_row.default_pricing_currency_id <>
      store_row.default_pricing_currency_id
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid commerce authority'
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
    authority.reservation_id,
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
    wallet_row.status::text,
    wallet_row.health_status::text,
    wallet_row.ownership_status::text,
    wallet_row.compliance_status::text,
    compliance_row.result::text,
    compliance_row.checked_at,
    compliance_row.valid_until,
    store_wallet_row.status::text,
    store_row.status::text,
    merchant_row.status::text,
    store_row.default_pricing_currency_id,
    wallet_row.network::text,
    wallet_row.asset::text,
    wallet_row.address_canonical;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_commerce_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant, no clock decision and no Schema54 mutation.
