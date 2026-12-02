-- Schema57 source unit: V28 exact-paid post-lock evidence supplement and sole
-- owner clock. All mutable row and fresh-set locks are already held when this
-- unit rereads revocation/contradiction ranges and evaluates validity.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._decide_v28_exact_paid_post_lock_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint,
  p_effect_id text
)
RETURNS TABLE(
  decision text,
  owner_time timestamptz,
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
  discovery_provenance_transaction_id uuid,
  discovery_aggregation_id uuid,
  discovery_promotion_id uuid,
  discovery_batch_id uuid,
  match_evidence_sha256 bytea,
  activation_attestation_id uuid,
  activation_request_id uuid,
  expected_amount_atomic numeric,
  invoice_version bigint,
  workflow_receipt_count bigint,
  consumer_ack_count bigint,
  quorum_evidence_count bigint,
  contradictory_attestation_count bigint,
  manifest_revocation_count bigint,
  activation_revocation_count bigint,
  competing_activation_count bigint,
  same_pair_revocation_count bigint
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
  transaction_row record;
  decision_row record;
  policy_row record;
  observation_a record;
  observation_b record;
  manifest_a record;
  manifest_b record;
  activation_attestation record;
  activation_request record;
  compliance_row record;
  legacy_discovery record;
  legacy_match_evidence bytea;
  quorum_count bigint;
  quorum_group_count bigint;
  quorum_attestation_count bigint;
  invalid_quorum_count bigint;
  contradiction_count bigint;
  manifest_revocations bigint;
  activation_revocations bigint;
  competing_activations bigint;
  pair_revocations bigint;
  owner_clock timestamptz;
  result_decision text := 'CONTAINMENT_REQUIRED';
BEGIN
  SELECT * INTO STRICT authority
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_effect_sets_v1(
      p_invoice_id,
      p_expected_invoice_version,
      p_effect_id
    );

  SELECT
    transaction_state.txid,
    transaction_state.event_index,
    transaction_state.block_number,
    transaction_state.block_timestamp,
    transaction_state.discovery_event_fingerprint_sha256
  INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  WHERE transaction_state.id = authority.blockchain_transaction_id;

  SELECT
    decision_state.decided_at,
    decision_state.agreed_event_fingerprint_sha256
  INTO STRICT decision_row
  FROM chain.chain_finality_decisions AS decision_state
  WHERE decision_state.id = authority.finality_decision_id;

  SELECT policy_state.not_found_solidified_margin_blocks
  INTO STRICT policy_row
  FROM chain.chain_finality_policies AS policy_state
  WHERE policy_state.chain_asset_id = authority.chain_asset_id;

  -- A24 quorum reread: every selected evidence row must still bind its current
  -- provider topology and the agreed transaction fingerprint.
  SELECT
    count(*),
    count(DISTINCT evidence.provider_group_id),
    count(DISTINCT evidence.attestation_id),
    count(*) FILTER (WHERE
      evidence.blockchain_transaction_id <>
        authority.blockchain_transaction_id
      OR attestation.blockchain_transaction_id <>
        authority.blockchain_transaction_id
      OR attestation.provider_group_id <> evidence.provider_group_id
      OR attestation.provider_group_config_version <> provider_group.config_version
      OR attestation.provider_id <> provider.id
      OR attestation.provider_config_version <> provider.config_version
      OR attestation.endpoint_id <> endpoint.id
      OR attestation.endpoint_config_version <> endpoint.config_version
      OR attestation.observation_result <> 'PRESENT'
      OR attestation.receipt_success IS DISTINCT FROM true
      OR evidence.event_fingerprint_sha256 <>
        decision_row.agreed_event_fingerprint_sha256
      OR attestation.event_fingerprint_sha256 <>
        decision_row.agreed_event_fingerprint_sha256
      OR attestation.valid_until < decision_row.decided_at
      OR provider_group.status <> 'ACTIVE'
      OR provider.status <> 'ACTIVE'
      OR endpoint.status <> 'ACTIVE'
    )
  INTO
    quorum_count,
    quorum_group_count,
    quorum_attestation_count,
    invalid_quorum_count
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
  JOIN chain.chain_provider_groups AS provider_group
    ON provider_group.id = evidence.provider_group_id
  JOIN chain.chain_providers AS provider
    ON provider.id = attestation.provider_id
  JOIN chain.chain_provider_endpoints AS endpoint
    ON endpoint.id = attestation.endpoint_id
  WHERE evidence.decision_id = authority.finality_decision_id;

  -- Any later contradictory observation after the decision requires
  -- containment. Valid repeated PRESENT evidence is harmless.
  SELECT count(*) INTO contradiction_count
  FROM chain.chain_finality_attestations AS attestation
  WHERE attestation.blockchain_transaction_id =
      authority.blockchain_transaction_id
    AND attestation.created_at >= decision_row.decided_at
    AND NOT (
      (
        attestation.observation_result = 'PRESENT'
        AND attestation.receipt_success IS TRUE
        AND attestation.event_fingerprint_sha256 =
          decision_row.agreed_event_fingerprint_sha256
      )
      OR (
        attestation.observation_result = 'NOT_FOUND'
        AND attestation.solidified_head_number <
          transaction_row.block_number +
            policy_row.not_found_solidified_margin_blocks
      )
    );

  SELECT
    observation.provider_group_id,
    observation.provider_manifest_id
  INTO STRICT observation_a
  FROM chain.chain_discovery_observations_v3 AS observation
  WHERE observation.id = authority.source_a_observation_id;

  SELECT
    observation.provider_group_id,
    observation.provider_manifest_id
  INTO STRICT observation_b
  FROM chain.chain_discovery_observations_v3 AS observation
  WHERE observation.id = authority.source_b_observation_id;

  SELECT
    provider_manifest.approved_at,
    provider_manifest.valid_until
  INTO STRICT manifest_a
  FROM chain.chain_provider_manifests AS provider_manifest
  WHERE provider_manifest.id = observation_a.provider_manifest_id;

  SELECT
    provider_manifest.approved_at,
    provider_manifest.valid_until
  INTO STRICT manifest_b
  FROM chain.chain_provider_manifests AS provider_manifest
  WHERE provider_manifest.id = observation_b.provider_manifest_id;

  SELECT count(*) INTO manifest_revocations
  FROM chain.chain_provider_manifest_revocations AS revocation
  WHERE revocation.provider_manifest_id IN (
    observation_a.provider_manifest_id,
    observation_b.provider_manifest_id
  );

  SELECT
    attestation.request_id,
    attestation.valid_from,
    attestation.valid_until
  INTO STRICT activation_attestation
  FROM chain.chain_production_activation_attestations_v1 AS attestation
  WHERE attestation.id = authority.activation_attestation_id;

  SELECT
    request.status,
    request.valid_from,
    request.valid_until
  INTO STRICT activation_request
  FROM chain.chain_activation_requests_v1 AS request
  WHERE request.id = activation_attestation.request_id;

  SELECT count(*) INTO activation_revocations
  FROM chain.chain_production_activation_revocations_v1 AS revocation
  WHERE revocation.attestation_id = authority.activation_attestation_id;

  SELECT
    compliance_check.checked_at,
    compliance_check.valid_until
  INTO STRICT compliance_row
  FROM wallet.wallet_compliance_checks AS compliance_check
  WHERE compliance_check.id = authority.wallet_compliance_check_id;

  SELECT count(*) INTO pair_revocations
  FROM chain.chain_production_activation_revocations_v1 AS revocation
  JOIN chain.chain_production_activation_attestations_v1 AS attestation
    ON attestation.id = revocation.attestation_id
  WHERE attestation.provider_group_a_id = observation_a.provider_group_id
    AND attestation.provider_manifest_a_id = observation_a.provider_manifest_id
    AND attestation.provider_group_b_id = observation_b.provider_group_id
    AND attestation.provider_manifest_b_id = observation_b.provider_manifest_id;

  SELECT count(*) INTO competing_activations
  FROM chain.chain_production_activation_attestations_v1 AS candidate
  JOIN chain.chain_activation_requests_v1 AS request
    ON request.id = candidate.request_id
  WHERE candidate.provider_group_a_id = observation_a.provider_group_id
    AND candidate.provider_manifest_a_id = observation_a.provider_manifest_id
    AND candidate.provider_group_b_id = observation_b.provider_group_id
    AND candidate.provider_manifest_b_id = observation_b.provider_manifest_id
    AND candidate.id <> authority.activation_attestation_id
    AND request.status = 'ATTESTED'
    AND transaction_row.block_timestamp >= candidate.valid_from
    AND transaction_row.block_timestamp <= candidate.valid_until
    AND NOT EXISTS (
      SELECT 1
      FROM chain.chain_production_activation_revocations_v1 AS revocation
      WHERE revocation.attestation_id = candidate.id
    );

  -- The allocation and permanent receipt must carry the frozen Schema54
  -- match-evidence digest. Derive its legacy Batch key from the already-bound
  -- transaction fingerprint; the V3 provenance remains authoritative and the
  -- retained V2 row is used only as the legacy encoding source.
  SELECT
    batch_state.batch_id,
    batch_state.chain_asset_id,
    batch_state.source_a_provider_group_id,
    batch_state.source_b_provider_group_id,
    batch_state.comparison_status,
    batch_state.comparison_fingerprint_sha256,
    event_state.fact_fingerprint_sha256
  INTO legacy_discovery
  FROM chain.chain_dual_discovery_event_decisions AS event_state
  JOIN chain.chain_dual_discovery_batches AS batch_state
    ON batch_state.batch_id = event_state.batch_id
  WHERE event_state.blockchain_transaction_id =
      authority.blockchain_transaction_id
    AND event_state.txid = transaction_row.txid
    AND event_state.event_index = transaction_row.event_index
    AND event_state.observation_status = 'SHARED'
    AND event_state.fact_fingerprint_sha256 =
      transaction_row.discovery_event_fingerprint_sha256
    AND batch_state.chain_asset_id = authority.chain_asset_id
    AND batch_state.outcome_status = 'COMMITTED'
  ORDER BY batch_state.recorded_at DESC, batch_state.batch_id DESC
  LIMIT 1;

  -- A pure V3 transaction can legally have no retained Schema54 Batch yet.
  -- That is a containment result and must not acquire a clock or identities;
  -- a later reviewed V3-to-legacy bridge owns creation of that projection.
  IF legacy_discovery.batch_id IS NOT NULL THEN
    SELECT payments.compute_finalized_exact_match_evidence_v1(
      authority.blockchain_transaction_id,
      authority.invoice_id,
      authority.reservation_id,
      authority.finality_decision_id,
      legacy_discovery.batch_id,
      authority.wallet_compliance_check_id
    )
    INTO STRICT legacy_match_evidence;

    IF legacy_discovery.chain_asset_id <> authority.chain_asset_id
      OR legacy_discovery.source_a_provider_group_id =
        legacy_discovery.source_b_provider_group_id
      OR NOT legacy_discovery.source_a_provider_group_id =
        ANY(authority.provider_group_ids)
      OR NOT legacy_discovery.source_b_provider_group_id =
        ANY(authority.provider_group_ids)
      OR legacy_discovery.comparison_status <> 'AGREED'
      OR pg_catalog.octet_length(
        legacy_discovery.comparison_fingerprint_sha256
      ) <> 32
      OR legacy_discovery.fact_fingerprint_sha256 <>
        decision_row.agreed_event_fingerprint_sha256
      OR pg_catalog.octet_length(legacy_match_evidence) <> 32
      OR legacy_match_evidence =
        pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
    THEN
      RAISE EXCEPTION 'invalid V28 exact-paid match evidence projection'
        USING ERRCODE = 'P2300';
    END IF;
  END IF;

  IF quorum_count = 2
    AND quorum_group_count = 2
    AND quorum_attestation_count = 2
    AND invalid_quorum_count = 0
    AND contradiction_count = 0
    AND manifest_revocations = 0
    AND activation_revocations = 0
    AND pair_revocations = 0
    AND competing_activations = 0
    AND legacy_discovery.batch_id IS NOT NULL
    AND legacy_match_evidence IS NOT NULL
    AND activation_attestation.request_id = authority.activation_request_id
    AND activation_request.status = 'ATTESTED'
  THEN
    -- Sole owner clock. No earlier helper is permitted to make a current-time
    -- eligibility decision.
    owner_clock := pg_catalog.clock_timestamp();
    IF owner_clock >= manifest_a.approved_at
      AND owner_clock < manifest_a.valid_until
      AND owner_clock >= manifest_b.approved_at
      AND owner_clock < manifest_b.valid_until
      AND owner_clock >= activation_attestation.valid_from
      AND owner_clock < activation_attestation.valid_until
      AND owner_clock >= activation_request.valid_from
      AND owner_clock < activation_request.valid_until
      AND owner_clock >= compliance_row.checked_at
      AND owner_clock < compliance_row.valid_until
      AND owner_clock >= authority.reservation_reserved_at
      AND owner_clock < authority.reservation_expires_at
    THEN
      result_decision := 'ELIGIBLE';
    END IF;
  END IF;

  RETURN QUERY SELECT
    result_decision,
    owner_clock,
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
    authority.discovery_provenance_transaction_id,
    authority.discovery_aggregation_id,
    authority.discovery_promotion_id,
    legacy_discovery.batch_id,
    legacy_match_evidence,
    authority.activation_attestation_id,
    authority.activation_request_id,
    authority.expected_amount_atomic,
    authority.invoice_version,
    authority.workflow_receipt_count,
    authority.consumer_ack_count,
    quorum_count,
    contradiction_count,
    manifest_revocations,
    activation_revocations,
    competing_activations,
    pair_revocations;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._decide_v28_exact_paid_post_lock_v1(uuid,bigint,text)
FROM PUBLIC;

-- Deliberately no runtime grant and no Schema54 business mutation.
