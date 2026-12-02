-- Schema57 source unit: V28 exact-paid provider topology and retained legacy
-- discovery authority. This unit continues the money-head lock order and
-- returns only owner-derived identities needed by the next graph family.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_provider_topology_v1(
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
  discovery_batch_id uuid,
  discovery_cohort_id uuid,
  discovery_cohort_config_version integer,
  batch_fingerprint_sha256 bytea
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
  head record;
  transaction_row record;
  group_ids uuid[];
  current_provider_ids uuid[];
  current_endpoint_ids uuid[];
  group_count integer;
  provider_count integer;
  endpoint_count integer;
  discovery_row record;
  legacy_transaction_rows integer;
  legacy_shared_rows integer;
  legacy_fingerprint_rows integer;
  legacy_committed_rows integer;
BEGIN
  SELECT * INTO STRICT head
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_money_head_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  SELECT
    transaction_state.txid,
    transaction_state.event_index,
    transaction_state.discovery_contract_version,
    transaction_state.discovery_event_fingerprint_sha256
  INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = head.blockchain_transaction_id;

  -- Family 5: current provider groups identified by immutable decision
  -- evidence. Canonical row order is part of the lock contract.
  PERFORM provider_group.id
  FROM chain.chain_provider_groups AS provider_group
  WHERE provider_group.id IN (
    SELECT evidence.provider_group_id
    FROM chain.chain_finality_decision_evidence AS evidence
    WHERE evidence.decision_id = head.finality_decision_id
  )
  ORDER BY provider_group.id
  FOR SHARE OF provider_group;

  SELECT
    pg_catalog.array_agg(provider_group.id ORDER BY provider_group.id),
    count(*)
  INTO group_ids, group_count
  FROM chain.chain_provider_groups AS provider_group
  WHERE provider_group.id IN (
    SELECT evidence.provider_group_id
    FROM chain.chain_finality_decision_evidence AS evidence
    WHERE evidence.decision_id = head.finality_decision_id
  )
    AND provider_group.status = 'ACTIVE'
    AND provider_group.network = 'TRON'
    AND provider_group.chain_id = 'mainnet'
    AND EXISTS (
      SELECT 1
      FROM chain.chain_finality_decision_evidence AS evidence
      JOIN chain.chain_finality_attestations AS attestation
        ON attestation.id = evidence.attestation_id
       AND attestation.blockchain_transaction_id = head.blockchain_transaction_id
       AND attestation.provider_group_id = provider_group.id
       AND attestation.provider_group_config_version = provider_group.config_version
       AND attestation.observation_result = 'PRESENT'
       AND attestation.receipt_success
      WHERE evidence.decision_id = head.finality_decision_id
        AND evidence.provider_group_id = provider_group.id
        AND evidence.event_fingerprint_sha256 =
          transaction_row.discovery_event_fingerprint_sha256
    );

  -- Family 6: current providers, derived only from the same evidence set.
  PERFORM provider.id
  FROM chain.chain_providers AS provider
  WHERE provider.id IN (
    SELECT attestation.provider_id
    FROM chain.chain_finality_decision_evidence AS evidence
    JOIN chain.chain_finality_attestations AS attestation
      ON attestation.id = evidence.attestation_id
    WHERE evidence.decision_id = head.finality_decision_id
  )
  ORDER BY provider.id
  FOR SHARE OF provider;

  SELECT
    pg_catalog.array_agg(provider.id ORDER BY provider.id),
    count(*)
  INTO current_provider_ids, provider_count
  FROM chain.chain_providers AS provider
  WHERE provider.id IN (
    SELECT attestation.provider_id
    FROM chain.chain_finality_decision_evidence AS evidence
    JOIN chain.chain_finality_attestations AS attestation
      ON attestation.id = evidence.attestation_id
     AND attestation.provider_config_version = provider.config_version
     AND attestation.provider_group_id = provider.provider_group_id
    WHERE evidence.decision_id = head.finality_decision_id
      AND provider.provider_group_id = ANY(group_ids)
  )
    AND provider.status = 'ACTIVE';

  -- Family 7: current endpoints, again in canonical UUID order.
  PERFORM endpoint.id
  FROM chain.chain_provider_endpoints AS endpoint
  WHERE endpoint.id IN (
    SELECT attestation.endpoint_id
    FROM chain.chain_finality_decision_evidence AS evidence
    JOIN chain.chain_finality_attestations AS attestation
      ON attestation.id = evidence.attestation_id
    WHERE evidence.decision_id = head.finality_decision_id
  )
  ORDER BY endpoint.id
  FOR SHARE OF endpoint;

  SELECT
    pg_catalog.array_agg(endpoint.id ORDER BY endpoint.id),
    count(*)
  INTO current_endpoint_ids, endpoint_count
  FROM chain.chain_provider_endpoints AS endpoint
  WHERE endpoint.id IN (
    SELECT attestation.endpoint_id
    FROM chain.chain_finality_decision_evidence AS evidence
    JOIN chain.chain_finality_attestations AS attestation
      ON attestation.id = evidence.attestation_id
     AND attestation.endpoint_config_version = endpoint.config_version
     AND attestation.provider_id = endpoint.provider_id
    WHERE evidence.decision_id = head.finality_decision_id
      AND endpoint.provider_id = ANY(current_provider_ids)
  )
    AND endpoint.status = 'ACTIVE';

  IF group_count <> 2
    OR provider_count <> 2
    OR endpoint_count <> 2
    OR group_ids[1] = group_ids[2]
    OR current_provider_ids[1] = current_provider_ids[2]
    OR current_endpoint_ids[1] = current_endpoint_ids[2]
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid provider topology'
      USING ERRCODE = 'P2300';
  END IF;

  IF transaction_row.discovery_contract_version NOT IN (2, 3) THEN
    RAISE EXCEPTION 'invalid V28 exact-paid discovery contract version'
      USING ERRCODE = 'P2300';
  END IF;

  -- Retained legacy discovery Batch/Event authority. The row locks are kept
  -- through commit and are ordered after every current topology lock. V3 has
  -- no synthetic V2 row; its authority is locked by the next provenance unit.
  IF transaction_row.discovery_contract_version = 2 THEN
  SELECT
    batch_state.batch_id,
    batch_state.chain_asset_id,
    batch_state.lease_generation,
    batch_state.discovery_cohort_id,
    batch_state.discovery_cohort_config_version,
    batch_state.source_a_provider_group_id,
    batch_state.source_a_provider_group_config_version,
    batch_state.source_a_provider_id,
    batch_state.source_a_provider_config_version,
    batch_state.source_a_endpoint_id,
    batch_state.source_a_endpoint_config_version,
    batch_state.source_b_provider_group_id,
    batch_state.source_b_provider_group_config_version,
    batch_state.source_b_provider_id,
    batch_state.source_b_provider_config_version,
    batch_state.source_b_endpoint_id,
    batch_state.source_b_endpoint_config_version,
    batch_state.outcome_status,
    batch_state.comparison_status,
    batch_state.batch_fingerprint_sha256,
    event_state.blockchain_transaction_id,
    event_state.txid,
    event_state.event_index,
    event_state.observation_status,
    event_state.fact_fingerprint_sha256
  INTO discovery_row
  FROM chain.chain_dual_discovery_event_decisions AS event_state
  JOIN chain.chain_dual_discovery_batches AS batch_state
    ON batch_state.batch_id = event_state.batch_id
  WHERE event_state.blockchain_transaction_id = head.blockchain_transaction_id
    AND event_state.txid = transaction_row.txid
    AND event_state.event_index = transaction_row.event_index
    AND event_state.observation_status = 'SHARED'
    AND event_state.fact_fingerprint_sha256 =
      transaction_row.discovery_event_fingerprint_sha256
    AND batch_state.chain_asset_id = head.chain_asset_id
    AND batch_state.outcome_status = 'COMMITTED'
  ORDER BY batch_state.recorded_at DESC, batch_state.batch_id DESC
  LIMIT 1
  FOR SHARE OF batch_state, event_state;

  IF discovery_row.batch_id IS NULL THEN
    SELECT
      count(*),
      count(*) FILTER (WHERE event_state.observation_status = 'SHARED'),
      count(*) FILTER (WHERE event_state.observation_status = 'SHARED'
        AND event_state.fact_fingerprint_sha256 =
          transaction_row.discovery_event_fingerprint_sha256),
      count(*) FILTER (WHERE event_state.observation_status = 'SHARED'
        AND event_state.fact_fingerprint_sha256 =
          transaction_row.discovery_event_fingerprint_sha256
        AND batch_state.chain_asset_id = head.chain_asset_id
        AND batch_state.outcome_status = 'COMMITTED')
    INTO
      legacy_transaction_rows,
      legacy_shared_rows,
      legacy_fingerprint_rows,
      legacy_committed_rows
    FROM chain.chain_dual_discovery_event_decisions AS event_state
    JOIN chain.chain_dual_discovery_batches AS batch_state
      ON batch_state.batch_id = event_state.batch_id
    WHERE event_state.blockchain_transaction_id = head.blockchain_transaction_id;

    RAISE EXCEPTION 'missing V28 exact-paid retained discovery authority'
      USING ERRCODE = 'P2300',
        DETAIL = pg_catalog.format(
          'transaction=%s shared=%s fingerprint=%s committed=%s',
          legacy_transaction_rows,
          legacy_shared_rows,
          legacy_fingerprint_rows,
          legacy_committed_rows
        );
  END IF;

  IF discovery_row.lease_generation < 1
    OR discovery_row.chain_asset_id <> head.chain_asset_id
    OR discovery_row.blockchain_transaction_id <> head.blockchain_transaction_id
    OR discovery_row.txid <> transaction_row.txid
    OR discovery_row.event_index <> transaction_row.event_index
    OR discovery_row.observation_status <> 'SHARED'
    OR discovery_row.fact_fingerprint_sha256 <>
      transaction_row.discovery_event_fingerprint_sha256
    OR discovery_row.outcome_status <> 'COMMITTED'
    OR discovery_row.comparison_status <> 'AGREED'
    OR discovery_row.source_a_provider_group_id =
      discovery_row.source_b_provider_group_id
    OR NOT discovery_row.source_a_provider_group_id = ANY(group_ids)
    OR NOT discovery_row.source_b_provider_group_id = ANY(group_ids)
    OR discovery_row.source_a_provider_id = discovery_row.source_b_provider_id
    OR NOT discovery_row.source_a_provider_id = ANY(current_provider_ids)
    OR NOT discovery_row.source_b_provider_id = ANY(current_provider_ids)
    OR discovery_row.source_a_endpoint_id = discovery_row.source_b_endpoint_id
    OR NOT discovery_row.source_a_endpoint_id = ANY(current_endpoint_ids)
    OR NOT discovery_row.source_b_endpoint_id = ANY(current_endpoint_ids)
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_provider_groups AS provider_group
      WHERE provider_group.id = discovery_row.source_a_provider_group_id
        AND provider_group.config_version =
          discovery_row.source_a_provider_group_config_version
    )
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_provider_groups AS provider_group
      WHERE provider_group.id = discovery_row.source_b_provider_group_id
        AND provider_group.config_version =
          discovery_row.source_b_provider_group_config_version
    )
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_providers AS provider
      WHERE provider.id = discovery_row.source_a_provider_id
        AND provider.config_version = discovery_row.source_a_provider_config_version
    )
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_providers AS provider
      WHERE provider.id = discovery_row.source_b_provider_id
        AND provider.config_version = discovery_row.source_b_provider_config_version
    )
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_provider_endpoints AS endpoint
      WHERE endpoint.id = discovery_row.source_a_endpoint_id
        AND endpoint.config_version = discovery_row.source_a_endpoint_config_version
    )
    OR NOT EXISTS (
      SELECT 1 FROM chain.chain_provider_endpoints AS endpoint
      WHERE endpoint.id = discovery_row.source_b_endpoint_id
        AND endpoint.config_version = discovery_row.source_b_endpoint_config_version
    )
  THEN
    RAISE EXCEPTION 'invalid V28 exact-paid retained discovery authority'
      USING ERRCODE = 'P2300';
  END IF;
  ELSE
    SELECT
      NULL::uuid AS batch_id,
      NULL::uuid AS discovery_cohort_id,
      NULL::integer AS discovery_cohort_config_version,
      NULL::bytea AS batch_fingerprint_sha256
    INTO discovery_row;
  END IF;

  RETURN QUERY SELECT
    head.chain_asset_id,
    head.blockchain_transaction_id,
    head.finality_decision_id,
    head.wallet_id,
    head.wallet_compliance_check_id,
    head.store_id,
    head.merchant_id,
    head.payment_intent_id,
    head.reservation_id,
    group_ids,
    current_provider_ids,
    current_endpoint_ids,
    transaction_row.discovery_contract_version,
    discovery_row.batch_id,
    discovery_row.discovery_cohort_id,
    discovery_row.discovery_cohort_config_version,
    discovery_row.batch_fingerprint_sha256;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_provider_topology_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant and no Schema54 mutation.
