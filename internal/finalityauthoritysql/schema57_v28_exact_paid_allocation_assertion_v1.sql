-- Schema57 source unit: V2/V3-aware deferred exact Allocation assertion.
-- The drained cutover replaces only ct_assert_v28_payment_allocation with this
-- trigger function. Transaction and Invoice/History/Outbox constraints remain
-- enabled and are forced together after receipt and protected ACK creation.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._assert_v28_exact_paid_allocation_v1()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
SET TimeZone = 'UTC'
SET row_security = on
AS $function$
DECLARE
  allocation_row payments.payment_allocations%ROWTYPE;
  transaction_row chain.blockchain_transactions%ROWTYPE;
  invoice_row payments.invoices%ROWTYPE;
  reservation_row payments.invoice_amount_reservations%ROWTYPE;
  decision_row chain.chain_finality_decisions%ROWTYPE;
  batch_row chain.chain_dual_discovery_batches%ROWTYPE;
  compliance_row wallet.wallet_compliance_checks%ROWTYPE;
  wallet_row wallet.wallets%ROWTYPE;
  expected_evidence bytea;
  scale numeric;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'exact-paid Allocation deletion is forbidden'
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO STRICT allocation_row
  FROM payments.payment_allocations AS allocation_state
  WHERE allocation_state.id = NEW.id;

  SELECT * INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = allocation_row.blockchain_transaction_id;

  SELECT * INTO STRICT invoice_row
  FROM payments.invoices AS invoice_state
  WHERE invoice_state.id = allocation_row.invoice_id;

  SELECT * INTO STRICT reservation_row
  FROM payments.invoice_amount_reservations AS reservation_state
  WHERE reservation_state.id = allocation_row.reservation_id;

  SELECT * INTO STRICT decision_row
  FROM chain.chain_finality_decisions AS decision_state
  WHERE decision_state.id = allocation_row.finality_decision_id
    AND decision_state.blockchain_transaction_id = transaction_row.id;

  SELECT * INTO STRICT batch_row
  FROM chain.chain_dual_discovery_batches AS batch_state
  WHERE batch_state.batch_id = allocation_row.discovery_batch_id;

  SELECT * INTO STRICT compliance_row
  FROM wallet.wallet_compliance_checks AS compliance_state
  WHERE compliance_state.id = allocation_row.wallet_compliance_check_id;

  SELECT * INTO STRICT wallet_row
  FROM wallet.wallets AS wallet_state
  WHERE wallet_state.id = invoice_row.wallet_id;

  scale := pg_catalog.power(10::numeric, invoice_row.asset_decimals);
  expected_evidence := payments.compute_finalized_exact_match_evidence_v1(
    transaction_row.id,
    invoice_row.id,
    reservation_row.id,
    decision_row.id,
    batch_row.batch_id,
    compliance_row.id
  );

  IF allocation_row.match_contract_version <> 1
    OR allocation_row.status <> 'CONFIRMED'
    OR allocation_row.match_method <> 'EXACT_AMOUNT'
    OR allocation_row.allocated_amount_atomic <> transaction_row.amount_atomic
    OR allocation_row.match_evidence_sha256 IS DISTINCT FROM expected_evidence
    OR pg_catalog.octet_length(expected_evidence) <> 32
    OR allocation_row.confirmed_at <> invoice_row.paid_at
    OR allocation_row.created_at <> invoice_row.paid_at
    OR allocation_row.updated_at <> invoice_row.paid_at
    OR allocation_row.allocation_sequence IS NOT NULL
    OR allocation_row.eligibility_class IS NOT NULL
    OR allocation_row.idempotency_key_sha256 IS NOT NULL
    OR allocation_row.cumulative_evidence_sha256 IS NOT NULL
    OR allocation_row.discovery_evidence_contract_version IS NOT NULL
    OR allocation_row.discovery_provenance_transaction_id IS NOT NULL
    OR allocation_row.discovery_aggregation_id IS NOT NULL
    OR allocation_row.discovery_promotion_id IS NOT NULL
    OR allocation_row.activation_attestation_id IS NOT NULL
    OR invoice_row.status <> 'PAID'
    OR invoice_row.funding_outcome <> 'EXACT'
    OR invoice_row.review_required
    OR invoice_row.received_amount_atomic <> transaction_row.amount_atomic
    OR invoice_row.confirmed_amount_atomic <> transaction_row.amount_atomic
    OR invoice_row.received_payment_amount <> transaction_row.amount_atomic / scale
    OR invoice_row.confirmed_payment_amount <> transaction_row.amount_atomic / scale
    OR invoice_row.expected_amount_atomic <> transaction_row.amount_atomic
    OR invoice_row.chain_asset_id <> transaction_row.chain_asset_id
    OR invoice_row.payment_address_canonical <> transaction_row.to_address_canonical
    OR reservation_row.invoice_id <> invoice_row.id
    OR reservation_row.store_id <> invoice_row.store_id
    OR reservation_row.wallet_id <> invoice_row.wallet_id
    OR reservation_row.chain_asset_id <> invoice_row.chain_asset_id
    OR reservation_row.expected_amount_atomic <> invoice_row.expected_amount_atomic
    OR reservation_row.released_at IS NOT NULL
    OR transaction_row.network <> 'TRON'
    OR transaction_row.transaction_status <> 'SUCCESS'
    OR transaction_row.confirmation_status <> 'CONFIRMED'
    OR transaction_row.finality_status <> 'SATISFIED'
    OR transaction_row.match_status <> 'ALLOCATED'
    OR transaction_row.discovery_contract_version NOT IN (2, 3)
    OR transaction_row.finality_decision_id <> decision_row.id
    OR decision_row.status <> 'SATISFIED'
    OR decision_row.agreed_event_fingerprint_sha256 <>
      transaction_row.discovery_event_fingerprint_sha256
    OR batch_row.chain_asset_id <> transaction_row.chain_asset_id
    OR batch_row.outcome_status <> 'COMMITTED'
    OR compliance_row.wallet_id <> wallet_row.id
    OR compliance_row.result <> 'CLEAR'
    OR pg_catalog.octet_length(compliance_row.evidence_hash) <> 32
    OR compliance_row.checked_at > invoice_row.paid_at
    OR compliance_row.valid_until <= invoice_row.paid_at
    OR wallet_row.merchant_id <> invoice_row.merchant_id
    OR wallet_row.chain_asset_id <> invoice_row.chain_asset_id
    OR wallet_row.address_canonical <> invoice_row.payment_address_canonical
    OR wallet_row.status NOT IN ('ACTIVE', 'PAUSED')
    OR wallet_row.ownership_status NOT IN ('VERIFIED', 'EXEMPTED')
    OR wallet_row.compliance_status <> 'CLEAR'
    OR NOT EXISTS (
      SELECT 1
      FROM chain.chain_dual_discovery_event_decisions AS event_state
      WHERE event_state.batch_id = batch_row.batch_id
        AND event_state.blockchain_transaction_id = transaction_row.id
        AND event_state.txid = transaction_row.txid
        AND event_state.event_index = transaction_row.event_index
        AND event_state.observation_status = 'SHARED'
        AND event_state.fact_fingerprint_sha256 =
          transaction_row.discovery_event_fingerprint_sha256
    )
    OR chain.payment_fact_has_conflict_v1(
      transaction_row.id,
      decision_row.id,
      batch_row.batch_id
    )
    OR EXISTS (
      SELECT 1
      FROM payments.payment_allocations AS competing
      WHERE competing.id <> allocation_row.id
        AND (
          competing.invoice_id = invoice_row.id
          OR competing.blockchain_transaction_id = transaction_row.id
        )
    )
    OR EXISTS (
      SELECT 1
      FROM wallet.wallet_compliance_checks AS later_check
      WHERE later_check.wallet_id = wallet_row.id
        AND (
          later_check.checked_at > compliance_row.checked_at
          OR (
            later_check.checked_at = compliance_row.checked_at
            AND later_check.id <> compliance_row.id
          )
        )
        AND later_check.created_at <= invoice_row.paid_at
    )
    OR (
      transaction_row.discovery_contract_version = 3
      AND NOT EXISTS (
        SELECT 1
        FROM chain.chain_discovery_transaction_provenance_v1 AS provenance
        JOIN chain.chain_discovery_aggregations_v3 AS aggregation
          ON aggregation.id = provenance.aggregation_id
        JOIN chain.chain_discovery_promotions_v1 AS promotion
          ON promotion.aggregation_id = aggregation.id
        JOIN chain.chain_production_activation_attestations_v1 AS activation
          ON activation.id = provenance.activation_attestation_id
         AND activation.id = promotion.activation_attestation_id
        WHERE provenance.blockchain_transaction_id = transaction_row.id
          AND provenance.activation_attribution = 'EXACT'
          AND aggregation.status = 'COMMITTED'
          AND promotion.status = 'PROMOTED'
          AND activation.valid_from <= transaction_row.block_timestamp
          AND activation.valid_until >= transaction_row.block_timestamp
          AND NOT EXISTS (
            SELECT 1
            FROM chain.chain_production_activation_revocations_v1 AS revocation
            WHERE revocation.attestation_id = activation.id
          )
      )
    )
  THEN
    RAISE EXCEPTION 'V28 exact-paid Allocation bundle assertion failed'
      USING ERRCODE = '23514';
  END IF;

  RETURN NULL;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._assert_v28_exact_paid_allocation_v1()
FROM PUBLIC,
  w2cpay_fa_admission_login,
  w2cpay_fa_fence_consumption_login,
  w2cpay_fa_exact_paid_workflow_login;

GRANT EXECUTE ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._assert_v28_exact_paid_allocation_v1()
TO w2cpay_table_owner;
