-- Schema57 source unit: V28 exact-paid existing Allocation and downstream
-- effect-set authority. Empty sets are selected under SERIALIZABLE with the
-- frozen predicates so PostgreSQL retains the required SIRead predicate locks.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_effect_sets_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint,
  p_effect_id text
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
  suffix_policy_status text,
  existing_allocation_count bigint,
  existing_allocation_total_atomic numeric,
  target_history_count bigint,
  active_delivery_attempt_count bigint,
  delivery_count bigint,
  unpublished_outbox_count bigint,
  target_outbox_count bigint,
  fulfillment_hold_count bigint,
  workflow_receipt_count bigint,
  consumer_ack_count bigint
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
  allocation_count bigint;
  allocation_total numeric;
  history_count bigint;
  attempt_count bigint;
  delivery_count_value bigint;
  outbox_count bigint;
  permanent_outbox_count_value bigint;
  hold_count bigint;
  receipt_count bigint;
  ack_count bigint;
BEGIN
  IF p_effect_id !~ '^[0-9a-f]{64}$'
    OR p_effect_id = pg_catalog.repeat('0', 64)
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid effect identity'
      USING ERRCODE = '22023';
  END IF;

  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_intent_reservation_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  -- Family 26: the exact Invoice allocation set. The empty-range read is
  -- intentional and must remain inside the SERIALIZABLE owner transaction.
  PERFORM allocation_state.id
  FROM payments.payment_allocations AS allocation_state
  WHERE allocation_state.invoice_id = authority.invoice_id
  ORDER BY allocation_state.allocation_sequence NULLS FIRST,
    allocation_state.id
  FOR UPDATE OF allocation_state;

  SELECT count(*), COALESCE(sum(allocation_state.allocated_amount_atomic), 0)
  INTO allocation_count, allocation_total
  FROM payments.payment_allocations AS allocation_state
  WHERE allocation_state.invoice_id = authority.invoice_id;

  PERFORM history_state.id
  FROM payments.invoice_status_history AS history_state
  WHERE history_state.invoice_id = authority.invoice_id
    AND history_state.invoice_version BETWEEN
      GREATEST(1::bigint, authority.invoice_version - 2)
      AND authority.invoice_version + 3
  ORDER BY history_state.invoice_version, history_state.id
  FOR UPDATE OF history_state;

  SELECT count(*) INTO history_count
  FROM payments.invoice_status_history AS history_state
  WHERE history_state.invoice_id = authority.invoice_id
    AND history_state.invoice_version IN (
      authority.invoice_version + 1,
      authority.invoice_version + 2,
      authority.invoice_version + 3
    );

  -- Families 27 through 30: downstream payment.paid effects in the frozen
  -- A15 order. Each predicate is retained even when the legal fresh set is
  -- empty.
  PERFORM attempt_state.id
  FROM webhook.delivery_attempts AS attempt_state
  JOIN webhook.deliveries AS delivery_scope
    ON delivery_scope.id = attempt_state.delivery_id
  JOIN webhook.events AS event_scope
    ON event_scope.id = delivery_scope.webhook_event_id
  WHERE event_scope.invoice_id = authority.invoice_id
    AND event_scope.event_type = 'payment.paid'
    AND attempt_state.outcome = 'IN_PROGRESS'
  ORDER BY attempt_state.id
  FOR UPDATE OF attempt_state;

  SELECT count(*) INTO attempt_count
  FROM webhook.delivery_attempts AS attempt_state
  JOIN webhook.deliveries AS delivery_scope
    ON delivery_scope.id = attempt_state.delivery_id
  JOIN webhook.events AS event_scope
    ON event_scope.id = delivery_scope.webhook_event_id
  WHERE event_scope.invoice_id = authority.invoice_id
    AND event_scope.event_type = 'payment.paid'
    AND attempt_state.outcome = 'IN_PROGRESS';

  PERFORM delivery_state.id
  FROM webhook.deliveries AS delivery_state
  JOIN webhook.events AS event_scope
    ON event_scope.id = delivery_state.webhook_event_id
  WHERE event_scope.invoice_id = authority.invoice_id
    AND event_scope.event_type = 'payment.paid'
  ORDER BY delivery_state.id
  FOR UPDATE OF delivery_state;

  SELECT count(*) INTO delivery_count_value
  FROM webhook.deliveries AS delivery_state
  JOIN webhook.events AS event_scope
    ON event_scope.id = delivery_state.webhook_event_id
  WHERE event_scope.invoice_id = authority.invoice_id
    AND event_scope.event_type = 'payment.paid';

  PERFORM outbox_state.id
  FROM infra.outbox_events AS outbox_state
  WHERE outbox_state.aggregate_type = 'INVOICE'
    AND outbox_state.aggregate_id = authority.invoice_id
    AND outbox_state.event_type = 'payment.paid'
    AND outbox_state.state <> 'PUBLISHED'
  ORDER BY outbox_state.id
  FOR UPDATE OF outbox_state;

  SELECT count(*) INTO outbox_count
  FROM infra.outbox_events AS outbox_state
  WHERE outbox_state.aggregate_type = 'INVOICE'
    AND outbox_state.aggregate_id = authority.invoice_id
    AND outbox_state.event_type = 'payment.paid'
    AND outbox_state.state <> 'PUBLISHED';

  PERFORM outbox_state.id
  FROM infra.outbox_events AS outbox_state
  WHERE outbox_state.aggregate_type = 'INVOICE'
    AND outbox_state.aggregate_id = authority.invoice_id
    AND outbox_state.aggregate_version BETWEEN
      GREATEST(1::bigint, authority.invoice_version - 2)
      AND authority.invoice_version + 3
  ORDER BY outbox_state.aggregate_version,
    outbox_state.event_type,
    outbox_state.id
  FOR UPDATE OF outbox_state;

  SELECT count(*) INTO permanent_outbox_count_value
  FROM infra.outbox_events AS outbox_state
  WHERE outbox_state.aggregate_type = 'INVOICE'
    AND outbox_state.aggregate_id = authority.invoice_id
    AND outbox_state.aggregate_version IN (
      authority.invoice_version + 1,
      authority.invoice_version + 2,
      authority.invoice_version + 3
    );

  PERFORM hold_state.id
  FROM fulfillment.holds AS hold_state
  WHERE hold_state.invoice_id = authority.invoice_id
  ORDER BY hold_state.id
  FOR UPDATE OF hold_state;

  SELECT count(*) INTO hold_count
  FROM fulfillment.holds AS hold_state
  WHERE hold_state.invoice_id = authority.invoice_id;

  -- Families 31 and 32: permanent workflow result ranges are keyed by the
  -- sealed effect identity, which only the outer owner facade may supply.
  -- These empty-range reads remain inside the same SERIALIZABLE transaction.
  PERFORM receipt_state.effect_id
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .workflow_effect_receipts AS receipt_state
  WHERE receipt_state.effect_id = p_effect_id
  ORDER BY receipt_state.effect_id
  FOR UPDATE OF receipt_state;

  SELECT count(*) INTO receipt_count
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .workflow_effect_receipts AS receipt_state
  WHERE receipt_state.effect_id = p_effect_id;

  PERFORM ack_state.outbox_id
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .consumer_outbox_acks AS ack_state
  WHERE ack_state.effect_id = p_effect_id
  ORDER BY ack_state.outbox_id
  FOR UPDATE OF ack_state;

  SELECT count(*) INTO ack_count
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    .consumer_outbox_acks AS ack_state
  WHERE ack_state.effect_id = p_effect_id;

  IF allocation_count <> 0
    OR allocation_total <> 0
    OR history_count <> 0
    OR attempt_count <> 0
    OR delivery_count_value <> 0
    OR outbox_count <> 0
    OR permanent_outbox_count_value <> 0
    OR hold_count <> 0
    OR receipt_count <> 0
    OR ack_count <> 0
  THEN
    RAISE EXCEPTION 'non-fresh V28 exact-paid effect authority'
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
    authority.invoice_id,
    authority.reservation_id,
    authority.suffix_policy_id,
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
    authority.pricing_currency_id,
    authority.pricing_currency_code,
    authority.pricing_amount,
    authority.payment_network,
    authority.payment_asset,
    authority.base_payment_amount,
    authority.expected_payment_amount,
    authority.base_amount_atomic,
    authority.expected_amount_atomic,
    authority.invoice_status,
    authority.funding_outcome,
    authority.invoice_version,
    authority.reservation_reserved_at,
    authority.reservation_expires_at,
    authority.reservation_reuse_after,
    authority.suffix_policy_status,
    allocation_count,
    allocation_total,
    history_count,
    attempt_count,
    delivery_count_value,
    outbox_count,
    permanent_outbox_count_value,
    hold_count,
    receipt_count,
    ack_count;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_effect_sets_v1(uuid,bigint,text)
FROM PUBLIC;

-- Deliberately no runtime grant, no clock decision and no Schema54 mutation.
