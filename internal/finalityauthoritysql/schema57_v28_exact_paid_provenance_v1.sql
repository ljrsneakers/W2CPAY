-- Schema57 source unit: V28 exact-paid V3 provenance, aggregation and
-- promotion authority. V2 is represented only by its already-locked legacy
-- discovery row; V3 must provide this complete immutable chain.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_provenance_v1(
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
  canonical_evidence_sha256 bytea,
  aggregation_result_sha256 bytea,
  promotion_result_sha256 bytea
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
  topology record;
  transaction_row record;
  provenance_row record;
  aggregation_row record;
  promotion_row record;
BEGIN
  SELECT * INTO STRICT topology
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_provider_topology_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  SELECT
    transaction_state.canonical_evidence_digest_sha256
  INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = topology.blockchain_transaction_id;

  IF topology.discovery_contract_version = 3 THEN
    SELECT
      provenance.blockchain_transaction_id,
      provenance.aggregation_id,
      provenance.source_a_observation_id,
      provenance.source_b_observation_id,
      provenance.canonical_evidence_sha256,
      provenance.activation_attestation_id,
      provenance.activation_attribution
    INTO STRICT provenance_row
    FROM chain.chain_discovery_transaction_provenance_v1 AS provenance
    WHERE provenance.blockchain_transaction_id = topology.blockchain_transaction_id
    ORDER BY provenance.blockchain_transaction_id
    FOR SHARE OF provenance;

    SELECT
      aggregation.id,
      aggregation.chain_asset_id,
      aggregation.source_a_observation_id,
      aggregation.source_b_observation_id,
      aggregation.status,
      aggregation.result_sha256,
      aggregation.committed_at
    INTO STRICT aggregation_row
    FROM chain.chain_discovery_aggregations_v3 AS aggregation
    WHERE aggregation.id = provenance_row.aggregation_id
    ORDER BY aggregation.id
    FOR SHARE OF aggregation;

    SELECT
      promotion.id,
      promotion.aggregation_id,
      promotion.status,
      promotion.result_sha256,
      promotion.blocked_reason_code,
      promotion.blocked_evidence_sha256,
      promotion.promoted_at,
      promotion.abandoned_at,
      promotion.activation_attestation_id
    INTO STRICT promotion_row
    FROM chain.chain_discovery_promotions_v1 AS promotion
    WHERE promotion.aggregation_id = aggregation_row.id
    ORDER BY promotion.id
    FOR SHARE OF promotion;

    IF provenance_row.blockchain_transaction_id <>
        topology.blockchain_transaction_id
      OR provenance_row.source_a_observation_id =
        provenance_row.source_b_observation_id
      OR provenance_row.canonical_evidence_sha256 IS NULL
      OR pg_catalog.octet_length(provenance_row.canonical_evidence_sha256) <> 32
      OR provenance_row.canonical_evidence_sha256 <>
        transaction_row.canonical_evidence_digest_sha256
      OR provenance_row.activation_attribution <> 'EXACT'
      OR provenance_row.activation_attestation_id IS NULL
      OR aggregation_row.id <> provenance_row.aggregation_id
      OR aggregation_row.chain_asset_id <> topology.chain_asset_id
      OR aggregation_row.source_a_observation_id <>
        provenance_row.source_a_observation_id
      OR aggregation_row.source_b_observation_id <>
        provenance_row.source_b_observation_id
      OR aggregation_row.status <> 'COMMITTED'
      OR aggregation_row.committed_at IS NULL
      OR aggregation_row.result_sha256 IS NULL
      OR pg_catalog.octet_length(aggregation_row.result_sha256) <> 32
      OR promotion_row.aggregation_id <> aggregation_row.id
      OR promotion_row.status <> 'PROMOTED'
      OR promotion_row.promoted_at IS NULL
      OR promotion_row.abandoned_at IS NOT NULL
      OR promotion_row.blocked_reason_code IS NOT NULL
      OR promotion_row.blocked_evidence_sha256 IS NOT NULL
      OR promotion_row.result_sha256 IS NULL
      OR pg_catalog.octet_length(promotion_row.result_sha256) <> 32
      OR promotion_row.activation_attestation_id <>
        provenance_row.activation_attestation_id
    THEN
      RAISE EXCEPTION 'invalid V28 exact-paid V3 provenance authority'
        USING ERRCODE = 'P2300';
    END IF;
  ELSE
    SELECT
      NULL::uuid AS blockchain_transaction_id,
      NULL::uuid AS aggregation_id,
      NULL::uuid AS source_a_observation_id,
      NULL::uuid AS source_b_observation_id,
      NULL::uuid AS activation_attestation_id,
      NULL::bytea AS canonical_evidence_sha256
    INTO provenance_row;
    SELECT NULL::uuid AS id, NULL::bytea AS result_sha256
    INTO aggregation_row;
    SELECT NULL::uuid AS id, NULL::bytea AS result_sha256
    INTO promotion_row;
  END IF;

  RETURN QUERY SELECT
    topology.chain_asset_id,
    topology.blockchain_transaction_id,
    topology.finality_decision_id,
    topology.wallet_id,
    topology.wallet_compliance_check_id,
    topology.store_id,
    topology.merchant_id,
    topology.payment_intent_id,
    topology.reservation_id,
    topology.provider_group_ids,
    topology.provider_ids,
    topology.endpoint_ids,
    topology.discovery_contract_version,
    provenance_row.blockchain_transaction_id,
    provenance_row.aggregation_id,
    promotion_row.id,
    provenance_row.source_a_observation_id,
    provenance_row.source_b_observation_id,
    provenance_row.activation_attestation_id,
    provenance_row.canonical_evidence_sha256,
    aggregation_row.result_sha256,
    promotion_row.result_sha256;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_provenance_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant and no Schema54 mutation.
