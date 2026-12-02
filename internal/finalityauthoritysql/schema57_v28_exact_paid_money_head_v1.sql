-- Schema57 source unit: V28 exact-paid owner-derived money locator and the
-- first four members of the frozen Schema54 money lock order.  The public
-- facade never accepts these keys: it obtains the Invoice ID/version from the
-- protected carrier and this unit derives every remaining key from Schema54.
--
-- The final drained 000057 transaction must grant the workflow owner only the
-- exact Schema54 read/lock privileges used here.  This source unit itself
-- creates no runtime grant and performs no business mutation.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._pre_read_v28_exact_paid_money_locator_v1(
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
  to_address_canonical_hex text,
  amount_atomic text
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
  invoice_row record;
  wallet_row record;
  transaction_ids uuid[];
  reservation_ids uuid[];
  compliance_ids uuid[];
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'serializable'
    OR p_expected_invoice_version < 0
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid money locator transaction'
      USING ERRCODE = '25001';
  END IF;

  SELECT
    invoice_state.chain_asset_id,
    invoice_state.wallet_id,
    invoice_state.store_id,
    invoice_state.merchant_id,
    invoice_state.payment_intent_id,
    invoice_state.payment_address_canonical,
    invoice_state.expected_amount_atomic,
    invoice_state.created_at,
    invoice_state.expires_at
  INTO STRICT invoice_row
  FROM payments.invoices AS invoice_state
  WHERE invoice_state.id = p_invoice_id
    AND invoice_state.invoice_version = p_expected_invoice_version;

  IF NOT EXISTS (
    SELECT 1
    FROM payments.payment_intents AS intent_state
    WHERE intent_state.id = invoice_row.payment_intent_id
      AND intent_state.current_invoice_id = p_invoice_id
      AND intent_state.store_id = invoice_row.store_id
      AND intent_state.merchant_id = invoice_row.merchant_id
  ) THEN
    RAISE EXCEPTION 'invalid V28 exact-paid Invoice predecessor'
      USING ERRCODE = 'P2300';
  END IF;

  SELECT
    wallet_state.id
  INTO STRICT wallet_row
  FROM wallet.wallets AS wallet_state
  WHERE wallet_state.id = invoice_row.wallet_id
    AND wallet_state.chain_asset_id = invoice_row.chain_asset_id
    AND wallet_state.merchant_id = invoice_row.merchant_id
    AND wallet_state.address_canonical = invoice_row.payment_address_canonical;

  SELECT pg_catalog.array_agg(candidate.id ORDER BY candidate.id)
  INTO transaction_ids
  FROM (
    SELECT transaction_state.id
    FROM chain.blockchain_transactions AS transaction_state
    JOIN chain.chain_finality_decisions AS decision_state
      ON decision_state.id = transaction_state.finality_decision_id
     AND decision_state.blockchain_transaction_id = transaction_state.id
     AND decision_state.status = 'SATISFIED'
    WHERE transaction_state.chain_asset_id = invoice_row.chain_asset_id
      AND transaction_state.to_address_canonical = invoice_row.payment_address_canonical
      AND transaction_state.amount_atomic = invoice_row.expected_amount_atomic
      AND transaction_state.block_timestamp >= invoice_row.created_at
      AND transaction_state.block_timestamp <= invoice_row.expires_at
      AND transaction_state.network = 'TRON'
      AND transaction_state.transaction_status = 'SUCCESS'
      AND transaction_state.confirmation_status = 'CONFIRMED'
      AND transaction_state.finality_status = 'SATISFIED'
      AND transaction_state.match_status = 'UNMATCHED'
    ORDER BY transaction_state.id
    LIMIT 2
  ) AS candidate;

  SELECT pg_catalog.array_agg(candidate.id ORDER BY candidate.id)
  INTO reservation_ids
  FROM (
    SELECT reservation_state.id
    FROM payments.invoice_amount_reservations AS reservation_state
    WHERE reservation_state.invoice_id = p_invoice_id
      AND reservation_state.wallet_id = invoice_row.wallet_id
      AND reservation_state.store_id = invoice_row.store_id
      AND reservation_state.chain_asset_id = invoice_row.chain_asset_id
      AND reservation_state.expected_amount_atomic = invoice_row.expected_amount_atomic
      AND reservation_state.released_at IS NULL
    ORDER BY reservation_state.id
    LIMIT 2
  ) AS candidate;

  SELECT pg_catalog.array_agg(candidate.id ORDER BY candidate.id)
  INTO compliance_ids
  FROM (
    SELECT compliance_state.id
    FROM wallet.wallet_compliance_checks AS compliance_state
    WHERE compliance_state.wallet_id = invoice_row.wallet_id
      AND compliance_state.check_type = 'TETHER_BLACKLIST'
      AND compliance_state.result = 'CLEAR'
    ORDER BY compliance_state.checked_at DESC, compliance_state.id DESC
    LIMIT 1
  ) AS candidate;

  IF COALESCE(pg_catalog.cardinality(transaction_ids), 0) <> 1
    OR COALESCE(pg_catalog.cardinality(reservation_ids), 0) <> 1
    OR COALESCE(pg_catalog.cardinality(compliance_ids), 0) <> 1
  THEN
    RAISE EXCEPTION 'ambiguous V28 exact-paid money locator'
      USING ERRCODE = 'P2300',
        DETAIL = pg_catalog.format(
          'transactions=%s reservations=%s compliance=%s',
          COALESCE(pg_catalog.cardinality(transaction_ids), 0),
          COALESCE(pg_catalog.cardinality(reservation_ids), 0),
          COALESCE(pg_catalog.cardinality(compliance_ids), 0)
        );
  END IF;

  RETURN QUERY
  SELECT
    invoice_row.chain_asset_id,
    transaction_ids[1],
    transaction_state.finality_decision_id,
    invoice_row.wallet_id,
    compliance_ids[1],
    invoice_row.store_id,
    invoice_row.merchant_id,
    invoice_row.payment_intent_id,
    reservation_ids[1],
    pg_catalog.encode(transaction_state.to_address_canonical, 'hex'),
    transaction_state.amount_atomic::text
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = transaction_ids[1];
END
$function$;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_money_head_v1(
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
  decision_version bigint,
  agreed_event_fingerprint_sha256 bytea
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
  locator record;
  asset_row record;
  transaction_row record;
  policy_row record;
  decision_row record;
BEGIN
  SELECT * INTO STRICT locator
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._pre_read_v28_exact_paid_money_locator_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  -- Preserve M28's exact-tuple and conflict serialization before acquiring
  -- the code-owned Schema54 row locks. Both locks are transaction scoped.
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(
      'w2cpay-v28-exact:' || locator.chain_asset_id::text || ':' ||
      locator.to_address_canonical_hex || ':' || locator.amount_atomic,
      0
    )
  );
  PERFORM pg_catalog.pg_advisory_xact_lock_shared(
    pg_catalog.hashtextextended(
      'w2cpay-v28-discovery-conflict:' || locator.chain_asset_id::text,
      0
    )
  );

  SELECT
    asset_state.id,
    asset_state.network,
    asset_state.chain_id,
    asset_state.asset_code,
    asset_state.token_standard,
    asset_state.contract_address,
    asset_state.contract_address_canonical,
    asset_state.decimals,
    asset_state.finality_policy,
    asset_state.status
  INTO STRICT asset_row
  FROM chain.chain_assets AS asset_state
  WHERE asset_state.id = locator.chain_asset_id
  ORDER BY asset_state.id
  FOR SHARE OF asset_state;

  SELECT
    transaction_state.id,
    transaction_state.chain_asset_id,
    transaction_state.network,
    transaction_state.token_contract,
    transaction_state.to_address_canonical,
    transaction_state.amount_atomic,
    transaction_state.transaction_status,
    transaction_state.confirmation_status,
    transaction_state.finality_status,
    transaction_state.match_status,
    transaction_state.finality_decision_id,
    transaction_state.discovery_event_fingerprint_sha256
  INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = locator.blockchain_transaction_id
  ORDER BY transaction_state.id
  FOR UPDATE OF transaction_state;

  SELECT
    policy_state.chain_asset_id,
    policy_state.policy_version,
    policy_state.required_independent_groups,
    policy_state.status
  INTO STRICT policy_row
  FROM chain.chain_finality_policies AS policy_state
  WHERE policy_state.chain_asset_id = locator.chain_asset_id
  ORDER BY policy_state.chain_asset_id
  FOR SHARE OF policy_state;

  SELECT
    decision_state.id,
    decision_state.blockchain_transaction_id,
    decision_state.policy_version,
    decision_state.required_independent_groups,
    decision_state.agreed_event_fingerprint_sha256,
    decision_state.status,
    decision_state.decision_version,
    decision_state.revoked_at
  INTO STRICT decision_row
  FROM chain.chain_finality_decisions AS decision_state
  WHERE decision_state.id = locator.finality_decision_id
  ORDER BY decision_state.id
  FOR UPDATE OF decision_state;

  IF asset_row.network <> 'TRON'
    OR asset_row.chain_id <> 'mainnet'
    OR asset_row.asset_code <> 'USDT'
    OR asset_row.token_standard <> 'TRC20'
    OR asset_row.contract_address <> 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
    OR asset_row.contract_address_canonical <>
      pg_catalog.decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c', 'hex')
    OR asset_row.decimals <> 6
    OR asset_row.finality_policy <> 'SOLIDIFIED'
    OR asset_row.status <> 'ACTIVE'
    OR transaction_row.chain_asset_id <> asset_row.id
    OR transaction_row.network <> asset_row.network
    OR transaction_row.token_contract <> asset_row.contract_address
    OR pg_catalog.encode(transaction_row.to_address_canonical, 'hex') <>
      locator.to_address_canonical_hex
    OR transaction_row.amount_atomic::text <> locator.amount_atomic
    OR transaction_row.transaction_status <> 'SUCCESS'
    OR transaction_row.confirmation_status <> 'CONFIRMED'
    OR transaction_row.finality_status <> 'SATISFIED'
    OR transaction_row.match_status <> 'UNMATCHED'
    OR transaction_row.finality_decision_id <> decision_row.id
    OR decision_row.blockchain_transaction_id <> transaction_row.id
    OR decision_row.id <> locator.finality_decision_id
    OR decision_row.status <> 'SATISFIED'
    OR decision_row.revoked_at IS NOT NULL
    OR decision_row.agreed_event_fingerprint_sha256 <>
      transaction_row.discovery_event_fingerprint_sha256
    OR policy_row.chain_asset_id <> asset_row.id
    OR policy_row.status <> 'ACTIVE'
    OR policy_row.policy_version <> decision_row.policy_version
    OR policy_row.required_independent_groups <>
      decision_row.required_independent_groups
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid locked money head'
      USING ERRCODE = 'P2300';
  END IF;

  RETURN QUERY SELECT
    locator.chain_asset_id,
    locator.blockchain_transaction_id,
    locator.finality_decision_id,
    locator.wallet_id,
    locator.wallet_compliance_check_id,
    locator.store_id,
    locator.merchant_id,
    locator.payment_intent_id,
    locator.reservation_id,
    decision_row.decision_version,
    decision_row.agreed_event_fingerprint_sha256;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._pre_read_v28_exact_paid_money_locator_v1(uuid,bigint),
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_money_head_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant. The sole facade will call this owner-only
-- unit after it has parsed the protected Invoice locator.
