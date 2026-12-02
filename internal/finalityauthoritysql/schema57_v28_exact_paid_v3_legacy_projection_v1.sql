-- Schema57 source unit: owner-only, replay-safe V3 to retained Schema54
-- discovery projection.  The projection is deliberately transaction-scoped:
-- it combines immutable V3 discovery provenance with the two immutable
-- finality attestations selected by the satisfied decision.  It does not
-- manufacture a second discovery authority or accept caller-supplied IDs.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._ensure_v28_exact_paid_v3_legacy_projection_v1(
  p_invoice_id uuid,
  p_expected_invoice_version bigint
)
RETURNS TABLE(
  projection_status text,
  discovery_batch_id uuid,
  projection_inserted boolean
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
  transaction_row record;
  provenance_row record;
  aggregation_row record;
  promotion_row record;
  cursor_row record;
  cohort_row record;
  source_a record;
  source_b record;
  block_evidence jsonb;
  legacy_parent_block_hash text;
  existing_batch_ids uuid[];
  derived_cohort_id uuid;
  derived_batch_id uuid;
  independence_evidence bytea;
  independence_checked_at timestamptz;
  independence_valid_until timestamptz;
  projection_recorded_at timestamptz;
  source_a_batch_fingerprint bytea;
  source_b_batch_fingerprint bytea;
  source_a_block_fingerprint bytea;
  source_b_block_fingerprint bytea;
  source_a_event_fingerprint bytea;
  source_b_event_fingerprint bytea;
  replay_scope_fingerprint bytea;
  comparison_fingerprint bytea;
  batch_fingerprint bytea;
  inserted_rows bigint := 0;
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'serializable'
    OR p_expected_invoice_version < 0
  THEN
    RAISE EXCEPTION 'invalid V28 V3 legacy projection transaction'
      USING ERRCODE = '25001';
  END IF;

  SELECT * INTO STRICT locator
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._pre_read_v28_exact_paid_money_locator_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  SELECT
    transaction_state.id,
    transaction_state.chain_asset_id,
    transaction_state.txid,
    transaction_state.event_index,
    transaction_state.block_number,
    transaction_state.block_hash,
    transaction_state.block_timestamp,
    transaction_state.token_contract,
    transaction_state.from_address,
    transaction_state.to_address,
    transaction_state.from_address_canonical,
    transaction_state.to_address_canonical,
    transaction_state.amount_atomic,
    transaction_state.discovery_contract_version,
    transaction_state.discovery_event_fingerprint_sha256,
    transaction_state.canonical_evidence_digest_sha256,
    asset_state.contract_address_canonical
  INTO STRICT transaction_row
  FROM chain.blockchain_transactions AS transaction_state
  JOIN chain.chain_assets AS asset_state
    ON asset_state.id = transaction_state.chain_asset_id
  WHERE transaction_state.id = locator.blockchain_transaction_id;

  IF transaction_row.discovery_contract_version <> 3 THEN
    RETURN QUERY SELECT
      'NOT_REQUIRED'::text,
      NULL::uuid,
      false;
    RETURN;
  END IF;

  -- A retained legacy projection, if present, is immutable.  Reuse it rather
  -- than forcing the deterministic V3 projection identity onto older data.
  SELECT pg_catalog.array_agg(candidate.batch_id ORDER BY candidate.batch_id)
  INTO existing_batch_ids
  FROM (
    SELECT event_state.batch_id
    FROM chain.chain_dual_discovery_event_decisions AS event_state
    JOIN chain.chain_dual_discovery_batches AS batch_state
      ON batch_state.batch_id = event_state.batch_id
    WHERE event_state.blockchain_transaction_id = transaction_row.id
      AND event_state.txid = transaction_row.txid
      AND event_state.event_index = transaction_row.event_index
      AND event_state.observation_status = 'SHARED'
      AND event_state.fact_fingerprint_sha256 =
        transaction_row.discovery_event_fingerprint_sha256
      AND batch_state.outcome_status = 'COMMITTED'
      AND batch_state.comparison_status = 'AGREED'
    ORDER BY batch_state.recorded_at DESC, batch_state.batch_id DESC
    LIMIT 2
  ) AS candidate;

  IF COALESCE(pg_catalog.cardinality(existing_batch_ids), 0) > 1 THEN
    RAISE EXCEPTION 'ambiguous retained V3 legacy projection'
      USING ERRCODE = 'P2300';
  ELSIF COALESCE(pg_catalog.cardinality(existing_batch_ids), 0) = 1 THEN
    RETURN QUERY SELECT
      'EXISTING'::text,
      existing_batch_ids[1],
      false;
    RETURN;
  END IF;

  -- Serialize all projectors for the same immutable transaction before the
  -- shared Schema54 cursor.  The final exact-paid money lock is acquired only
  -- after this helper returns, preserving cursor-before-money lock order.
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(
      'w2cpay-v28-v3-legacy-projection:' || transaction_row.id::text,
      0
    )
  );

  SELECT
    cursor_state.id,
    cursor_state.discovery_cohort_id,
    cursor_state.discovery_cohort_config_version,
    cursor_state.version
  INTO STRICT cursor_row
  FROM chain.chain_scan_cursors AS cursor_state
  WHERE cursor_state.chain_asset_id = transaction_row.chain_asset_id
    AND cursor_state.scanner_name = 'TRON_USDT_DUAL_RECEIPTS_V2'
  ORDER BY cursor_state.id
  FOR UPDATE OF cursor_state;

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
  WHERE provenance.blockchain_transaction_id = transaction_row.id;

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
  WHERE aggregation.id = provenance_row.aggregation_id;

  SELECT
    promotion.id,
    promotion.aggregation_id,
    promotion.lease_generation,
    promotion.status,
    promotion.result_sha256,
    promotion.promoted_at,
    promotion.activation_attestation_id
  INTO STRICT promotion_row
  FROM chain.chain_discovery_promotions_v1 AS promotion
  WHERE promotion.aggregation_id = aggregation_row.id;

  -- Normalize source slots by provider-group UUID, matching the Schema54
  -- cohort invariant, while retaining each source's exact V3 observation.
  SELECT
    evidence.provider_group_id,
    attestation.provider_group_config_version,
    attestation.provider_id,
    attestation.provider_config_version,
    attestation.endpoint_id,
    attestation.endpoint_config_version,
    attestation.operator_key_snapshot,
    attestation.trust_domain_snapshot,
    attestation.network_identity,
    attestation.provider_head_number,
    attestation.provider_head_hash,
    attestation.solidified_head_number,
    attestation.solidified_head_hash,
    attestation.content_fingerprint_sha256,
    attestation.raw_response_sha256,
    attestation.received_at,
    endpoint.host,
    endpoint.port,
    observation.id AS observation_id,
    observation.provider_manifest_id,
    observation.payload_sha256,
    observation.manifest,
    observation.events,
    manifest.approved_at AS manifest_approved_at,
    manifest.valid_until AS manifest_valid_until
  INTO STRICT source_a
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
   AND attestation.blockchain_transaction_id = transaction_row.id
   AND attestation.provider_group_id = evidence.provider_group_id
  JOIN chain.chain_provider_endpoints AS endpoint
    ON endpoint.id = attestation.endpoint_id
   AND endpoint.provider_id = attestation.provider_id
  JOIN chain.chain_discovery_observations_v3 AS observation
    ON observation.id IN (
      aggregation_row.source_a_observation_id,
      aggregation_row.source_b_observation_id
    )
   AND observation.provider_group_id = evidence.provider_group_id
  JOIN chain.chain_provider_manifests AS manifest
    ON manifest.id = observation.provider_manifest_id
   AND manifest.provider_group_id = evidence.provider_group_id
  WHERE evidence.decision_id = locator.finality_decision_id
    AND attestation.observation_result = 'PRESENT'
    AND attestation.receipt_success
    AND evidence.event_fingerprint_sha256 =
      transaction_row.discovery_event_fingerprint_sha256
  ORDER BY evidence.provider_group_id
  LIMIT 1;

  SELECT
    evidence.provider_group_id,
    attestation.provider_group_config_version,
    attestation.provider_id,
    attestation.provider_config_version,
    attestation.endpoint_id,
    attestation.endpoint_config_version,
    attestation.operator_key_snapshot,
    attestation.trust_domain_snapshot,
    attestation.network_identity,
    attestation.provider_head_number,
    attestation.provider_head_hash,
    attestation.solidified_head_number,
    attestation.solidified_head_hash,
    attestation.content_fingerprint_sha256,
    attestation.raw_response_sha256,
    attestation.received_at,
    endpoint.host,
    endpoint.port,
    observation.id AS observation_id,
    observation.provider_manifest_id,
    observation.payload_sha256,
    observation.manifest,
    observation.events,
    manifest.approved_at AS manifest_approved_at,
    manifest.valid_until AS manifest_valid_until
  INTO STRICT source_b
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
   AND attestation.blockchain_transaction_id = transaction_row.id
   AND attestation.provider_group_id = evidence.provider_group_id
  JOIN chain.chain_provider_endpoints AS endpoint
    ON endpoint.id = attestation.endpoint_id
   AND endpoint.provider_id = attestation.provider_id
  JOIN chain.chain_discovery_observations_v3 AS observation
    ON observation.id IN (
      aggregation_row.source_a_observation_id,
      aggregation_row.source_b_observation_id
    )
   AND observation.provider_group_id = evidence.provider_group_id
  JOIN chain.chain_provider_manifests AS manifest
    ON manifest.id = observation.provider_manifest_id
   AND manifest.provider_group_id = evidence.provider_group_id
  WHERE evidence.decision_id = locator.finality_decision_id
    AND attestation.observation_result = 'PRESENT'
    AND attestation.receipt_success
    AND evidence.event_fingerprint_sha256 =
      transaction_row.discovery_event_fingerprint_sha256
  ORDER BY evidence.provider_group_id
  OFFSET 1 LIMIT 1;

  SELECT item.value INTO STRICT block_evidence
  FROM pg_catalog.jsonb_array_elements(source_a.manifest -> 'blocks') AS item
  WHERE (item.value ->> 'number')::bigint = transaction_row.block_number;

  IF provenance_row.blockchain_transaction_id <> transaction_row.id
    OR provenance_row.source_a_observation_id =
      provenance_row.source_b_observation_id
    OR provenance_row.activation_attribution <> 'EXACT'
    OR provenance_row.activation_attestation_id IS NULL
    OR provenance_row.canonical_evidence_sha256 <>
      transaction_row.canonical_evidence_digest_sha256
    OR aggregation_row.chain_asset_id <> transaction_row.chain_asset_id
    OR aggregation_row.status <> 'COMMITTED'
    OR aggregation_row.committed_at IS NULL
    OR aggregation_row.result_sha256 IS NULL
    OR promotion_row.aggregation_id <> aggregation_row.id
    OR promotion_row.status <> 'PROMOTED'
    OR promotion_row.promoted_at IS NULL
    OR promotion_row.result_sha256 IS NULL
    OR promotion_row.activation_attestation_id <>
      provenance_row.activation_attestation_id
    OR source_a.provider_group_id >= source_b.provider_group_id
    OR source_a.provider_id = source_b.provider_id
    OR source_a.endpoint_id = source_b.endpoint_id
    OR source_a.operator_key_snapshot = source_b.operator_key_snapshot
    OR source_a.trust_domain_snapshot = source_b.trust_domain_snapshot
    OR source_a.network_identity <> source_b.network_identity
    OR source_a.network_identity <>
      'TRON/mainnet#7000000/' ||
      '00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5'
    OR source_a.manifest <> source_b.manifest
    OR source_a.events <> source_b.events
    OR NOT EXISTS (
      SELECT 1
      FROM pg_catalog.jsonb_array_elements(
        source_a.events -> 'transfers'
      ) AS item
      WHERE item.value ->> 'txid' = transaction_row.txid
        AND (item.value ->> 'event_index')::integer =
          transaction_row.event_index
        AND (item.value ->> 'block_number')::bigint =
          transaction_row.block_number
    )
    OR block_evidence ->> 'hash' <> transaction_row.block_hash
    OR (block_evidence ->> 'timestamp')::timestamptz <>
      transaction_row.block_timestamp
    OR (block_evidence ->> 'parent_hash') !~ '^[0-9a-f]{64}$'
    OR source_a.solidified_head_number < transaction_row.block_number
    OR source_b.solidified_head_number < transaction_row.block_number
  THEN
    RAISE EXCEPTION 'invalid V28 V3 legacy projection evidence'
      USING ERRCODE = 'P2300';
  END IF;

  -- Schema54 requires the first eight parent-hash bytes to encode height.
  -- V3 does not make that representation part of its first-block contract,
  -- so retain the V3 parent suffix and normalize only the legacy height
  -- prefix inside this explicitly namespaced compatibility projection.
  legacy_parent_block_hash := pg_catalog.encode(
    pg_catalog.int8send(transaction_row.block_number - 1) ||
    pg_catalog.substr(
      pg_catalog.decode(block_evidence ->> 'parent_hash', 'hex'),
      9,
      24
    ),
    'hex'
  );

  derived_cohort_id := transaction_row.chain_asset_id;
  derived_batch_id := transaction_row.id;
  independence_checked_at := GREATEST(
    source_a.manifest_approved_at,
    source_b.manifest_approved_at
  );
  independence_valid_until := LEAST(
    source_a.manifest_valid_until,
    source_b.manifest_valid_until,
    independence_checked_at + interval '180 days'
  );
  projection_recorded_at := GREATEST(
    aggregation_row.committed_at,
    promotion_row.promoted_at,
    source_a.received_at,
    source_b.received_at
  );

  IF independence_checked_at <= '1970-01-01 00:00:00+00'::timestamptz
    OR independence_valid_until <= independence_checked_at
    OR projection_recorded_at > independence_valid_until
  THEN
    RAISE EXCEPTION 'expired V28 V3 legacy projection evidence'
      USING ERRCODE = 'P2300';
  END IF;

  independence_evidence := public.digest(
    pg_catalog.convert_to(
      'W2CPAY_V28_V3_LEGACY_INDEPENDENCE_V1',
      'UTF8'
    ) || pg_catalog.uuid_send(source_a.provider_manifest_id) ||
    pg_catalog.uuid_send(source_b.provider_manifest_id) ||
    pg_catalog.uuid_send(source_a.provider_group_id) ||
    pg_catalog.uuid_send(source_b.provider_group_id),
    'sha256'
  );
  source_a_batch_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_SOURCE_A_V1', 'UTF8') ||
    source_a.payload_sha256 || source_a.content_fingerprint_sha256,
    'sha256'
  );
  source_b_batch_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_SOURCE_B_V1', 'UTF8') ||
    source_b.payload_sha256 || source_b.content_fingerprint_sha256,
    'sha256'
  );
  source_a_block_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_BLOCK_A_V1', 'UTF8') ||
    source_a_batch_fingerprint ||
    transaction_row.discovery_event_fingerprint_sha256,
    'sha256'
  );
  source_b_block_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_BLOCK_B_V1', 'UTF8') ||
    source_b_batch_fingerprint ||
    transaction_row.discovery_event_fingerprint_sha256,
    'sha256'
  );
  source_a_event_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_EVENT_A_V1', 'UTF8') ||
    source_a_batch_fingerprint ||
    transaction_row.discovery_event_fingerprint_sha256,
    'sha256'
  );
  source_b_event_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_EVENT_B_V1', 'UTF8') ||
    source_b_batch_fingerprint ||
    transaction_row.discovery_event_fingerprint_sha256,
    'sha256'
  );
  replay_scope_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_REPLAY_SCOPE_V1', 'UTF8') ||
    pg_catalog.uuid_send(aggregation_row.id) ||
    pg_catalog.uuid_send(transaction_row.id),
    'sha256'
  );
  comparison_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_COMPARISON_V1', 'UTF8') ||
    aggregation_row.result_sha256 ||
    transaction_row.discovery_event_fingerprint_sha256,
    'sha256'
  );
  batch_fingerprint := public.digest(
    pg_catalog.convert_to('W2CPAY_V28_V3_LEGACY_BATCH_V1', 'UTF8') ||
    promotion_row.result_sha256 || comparison_fingerprint ||
    pg_catalog.uuid_send(transaction_row.id),
    'sha256'
  );

  INSERT INTO chain.chain_discovery_cohorts (
    id, chain_asset_id, scanner_name,
    source_a_provider_group_id, source_a_provider_group_config_version,
    source_b_provider_group_id, source_b_provider_group_config_version,
    independence_evidence_sha256, independence_checked_at,
    independence_valid_until, status, status_reason_code,
    config_version, created_at, updated_at
  ) VALUES (
    derived_cohort_id, transaction_row.chain_asset_id,
    'TRON_USDT_DUAL_RECEIPTS_V2',
    source_a.provider_group_id, source_a.provider_group_config_version,
    source_b.provider_group_id, source_b.provider_group_config_version,
    independence_evidence, independence_checked_at,
    independence_valid_until, 'ACTIVE', NULL,
    1, projection_recorded_at, projection_recorded_at
  )
  ON CONFLICT (chain_asset_id, scanner_name) DO NOTHING;

  SELECT
    cohort.id,
    cohort.source_a_provider_group_id,
    cohort.source_a_provider_group_config_version,
    cohort.source_b_provider_group_id,
    cohort.source_b_provider_group_config_version,
    cohort.independence_evidence_sha256,
    cohort.independence_checked_at,
    cohort.independence_valid_until,
    cohort.status,
    cohort.config_version
  INTO STRICT cohort_row
  FROM chain.chain_discovery_cohorts AS cohort
  WHERE cohort.chain_asset_id = transaction_row.chain_asset_id
    AND cohort.scanner_name = 'TRON_USDT_DUAL_RECEIPTS_V2';

  IF cohort_row.source_a_provider_group_id <> source_a.provider_group_id
    OR cohort_row.source_a_provider_group_config_version < 1
    OR cohort_row.source_b_provider_group_id <> source_b.provider_group_id
    OR cohort_row.source_b_provider_group_config_version < 1
    OR cohort_row.status <> 'ACTIVE'
    OR projection_recorded_at > cohort_row.independence_valid_until
  THEN
    RAISE EXCEPTION 'incompatible V28 V3 legacy projection cohort'
      USING ERRCODE = 'P2300';
  END IF;

  IF cursor_row.discovery_cohort_id IS NULL THEN
    UPDATE chain.chain_scan_cursors
    SET discovery_cohort_id = cohort_row.id,
      discovery_cohort_config_version = cohort_row.config_version,
      version = cursor_row.version + 1,
      updated_at = projection_recorded_at
    WHERE id = cursor_row.id
      AND discovery_cohort_id IS NULL
      AND version = cursor_row.version;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'lost V28 V3 legacy projection cursor race'
        USING ERRCODE = '40001';
    END IF;
  ELSIF cursor_row.discovery_cohort_id <> cohort_row.id
    OR cursor_row.discovery_cohort_config_version <> cohort_row.config_version
  THEN
    RAISE EXCEPTION 'incompatible V28 V3 legacy projection cursor'
      USING ERRCODE = 'P2300';
  END IF;

  INSERT INTO chain.chain_dual_discovery_batches (
    batch_id, cursor_id, chain_asset_id, lease_generation,
    discovery_cohort_id, discovery_cohort_config_version,
    independence_evidence_sha256, independence_checked_at,
    independence_valid_until, network_identity,
    scan_from_block, scan_through_block, manifest_block_count,
    source_a_provider_group_id, source_a_provider_group_config_version,
    source_a_operator_key_snapshot, source_a_trust_domain_snapshot,
    source_a_provider_id, source_a_provider_config_version,
    source_a_endpoint_id, source_a_endpoint_config_version,
    source_a_endpoint_authority_snapshot,
    source_a_latest_block, source_a_latest_block_hash,
    source_a_solidified_block, source_a_solidified_block_hash,
    source_a_event_count, source_a_observation_fingerprint_sha256,
    source_b_provider_group_id, source_b_provider_group_config_version,
    source_b_operator_key_snapshot, source_b_trust_domain_snapshot,
    source_b_provider_id, source_b_provider_config_version,
    source_b_endpoint_id, source_b_endpoint_config_version,
    source_b_endpoint_authority_snapshot,
    source_b_latest_block, source_b_latest_block_hash,
    source_b_solidified_block, source_b_solidified_block_hash,
    source_b_event_count, source_b_observation_fingerprint_sha256,
    union_event_count, shared_event_count,
    source_a_only_event_count, source_b_only_event_count,
    diverged_block_count, inserted_transaction_count,
    replayed_transaction_count, initialized_probe_count,
    outcome_status, comparison_status, committed_next_block_number,
    replay_scope_fingerprint_sha256, comparison_fingerprint_sha256,
    batch_fingerprint_sha256, recorded_at
  ) VALUES (
    derived_batch_id, cursor_row.id, transaction_row.chain_asset_id,
    GREATEST(promotion_row.lease_generation, 1),
    cohort_row.id, cohort_row.config_version,
    cohort_row.independence_evidence_sha256,
    cohort_row.independence_checked_at,
    cohort_row.independence_valid_until,
    source_a.network_identity,
    transaction_row.block_number, transaction_row.block_number, 1,
    source_a.provider_group_id, source_a.provider_group_config_version,
    source_a.operator_key_snapshot, source_a.trust_domain_snapshot,
    source_a.provider_id, source_a.provider_config_version,
    source_a.endpoint_id, source_a.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_a.host, source_a.port)),
    source_a.provider_head_number, source_a.provider_head_hash,
    source_a.solidified_head_number, source_a.solidified_head_hash,
    1, source_a_batch_fingerprint,
    source_b.provider_group_id, source_b.provider_group_config_version,
    source_b.operator_key_snapshot, source_b.trust_domain_snapshot,
    source_b.provider_id, source_b.provider_config_version,
    source_b.endpoint_id, source_b.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_b.host, source_b.port)),
    source_b.provider_head_number, source_b.provider_head_hash,
    source_b.solidified_head_number, source_b.solidified_head_hash,
    1, source_b_batch_fingerprint,
    1, 1, 0, 0, 0, 0, 1, 0,
    'COMMITTED', 'AGREED', transaction_row.block_number + 1,
    replay_scope_fingerprint, comparison_fingerprint,
    batch_fingerprint, projection_recorded_at
  )
  ON CONFLICT (batch_id) DO NOTHING;
  GET DIAGNOSTICS inserted_rows = ROW_COUNT;

  INSERT INTO chain.chain_dual_discovery_block_observations (
    batch_id, source_slot,
    provider_group_id, provider_group_config_version,
    operator_key_snapshot, trust_domain_snapshot,
    provider_id, provider_config_version,
    endpoint_id, endpoint_config_version,
    endpoint_authority_snapshot,
    provider_latest_block, provider_latest_block_hash,
    provider_solidified_block, provider_solidified_block_hash,
    block_number, block_hash, parent_block_hash, block_timestamp,
    transaction_count, receipt_count, page_count, complete,
    event_set_fingerprint_sha256, comparison_status,
    raw_response_digest_sha256, observation_fingerprint_sha256,
    created_at
  ) VALUES
  (
    derived_batch_id, 'A',
    source_a.provider_group_id, source_a.provider_group_config_version,
    source_a.operator_key_snapshot, source_a.trust_domain_snapshot,
    source_a.provider_id, source_a.provider_config_version,
    source_a.endpoint_id, source_a.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_a.host, source_a.port)),
    source_a.provider_head_number, source_a.provider_head_hash,
    source_a.solidified_head_number, source_a.solidified_head_hash,
    transaction_row.block_number, transaction_row.block_hash,
    legacy_parent_block_hash, transaction_row.block_timestamp,
    1, 1, 1, true,
    transaction_row.discovery_event_fingerprint_sha256, 'AGREED',
    source_a.raw_response_sha256, source_a_block_fingerprint,
    projection_recorded_at
  ),
  (
    derived_batch_id, 'B',
    source_b.provider_group_id, source_b.provider_group_config_version,
    source_b.operator_key_snapshot, source_b.trust_domain_snapshot,
    source_b.provider_id, source_b.provider_config_version,
    source_b.endpoint_id, source_b.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_b.host, source_b.port)),
    source_b.provider_head_number, source_b.provider_head_hash,
    source_b.solidified_head_number, source_b.solidified_head_hash,
    transaction_row.block_number, transaction_row.block_hash,
    legacy_parent_block_hash, transaction_row.block_timestamp,
    1, 1, 1, true,
    transaction_row.discovery_event_fingerprint_sha256, 'AGREED',
    source_b.raw_response_sha256, source_b_block_fingerprint,
    projection_recorded_at
  )
  ON CONFLICT (batch_id, source_slot, block_number) DO NOTHING;

  INSERT INTO chain.chain_dual_discovery_event_observations (
    batch_id, source_slot, blockchain_transaction_id,
    provider_group_id, provider_group_config_version,
    operator_key_snapshot, trust_domain_snapshot,
    provider_id, provider_config_version,
    endpoint_id, endpoint_config_version,
    endpoint_authority_snapshot,
    txid, event_index, block_number, block_hash, block_timestamp,
    token_contract, token_contract_canonical,
    from_address, to_address,
    from_address_canonical, to_address_canonical,
    amount_atomic, raw_response_digest_sha256,
    fact_fingerprint_sha256, observation_fingerprint_sha256,
    created_at
  ) VALUES
  (
    derived_batch_id, 'A', transaction_row.id,
    source_a.provider_group_id, source_a.provider_group_config_version,
    source_a.operator_key_snapshot, source_a.trust_domain_snapshot,
    source_a.provider_id, source_a.provider_config_version,
    source_a.endpoint_id, source_a.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_a.host, source_a.port)),
    transaction_row.txid, transaction_row.event_index,
    transaction_row.block_number, transaction_row.block_hash,
    transaction_row.block_timestamp, transaction_row.token_contract,
    transaction_row.contract_address_canonical,
    transaction_row.from_address, transaction_row.to_address,
    transaction_row.from_address_canonical,
    transaction_row.to_address_canonical,
    transaction_row.amount_atomic, source_a.raw_response_sha256,
    transaction_row.discovery_event_fingerprint_sha256,
    source_a_event_fingerprint, projection_recorded_at
  ),
  (
    derived_batch_id, 'B', transaction_row.id,
    source_b.provider_group_id, source_b.provider_group_config_version,
    source_b.operator_key_snapshot, source_b.trust_domain_snapshot,
    source_b.provider_id, source_b.provider_config_version,
    source_b.endpoint_id, source_b.endpoint_config_version,
    pg_catalog.lower(pg_catalog.format('%s:%s', source_b.host, source_b.port)),
    transaction_row.txid, transaction_row.event_index,
    transaction_row.block_number, transaction_row.block_hash,
    transaction_row.block_timestamp, transaction_row.token_contract,
    transaction_row.contract_address_canonical,
    transaction_row.from_address, transaction_row.to_address,
    transaction_row.from_address_canonical,
    transaction_row.to_address_canonical,
    transaction_row.amount_atomic, source_b.raw_response_sha256,
    transaction_row.discovery_event_fingerprint_sha256,
    source_b_event_fingerprint, projection_recorded_at
  )
  ON CONFLICT (batch_id, source_slot, txid, event_index) DO NOTHING;

  INSERT INTO chain.chain_dual_discovery_event_decisions (
    batch_id, blockchain_transaction_id, txid, event_index,
    observation_status,
    source_a_observation_fingerprint_sha256,
    source_b_observation_fingerprint_sha256,
    fact_fingerprint_sha256, created_at
  ) VALUES (
    derived_batch_id, transaction_row.id,
    transaction_row.txid, transaction_row.event_index,
    'SHARED', source_a_event_fingerprint, source_b_event_fingerprint,
    transaction_row.discovery_event_fingerprint_sha256,
    projection_recorded_at
  )
  ON CONFLICT (batch_id, txid, event_index) DO NOTHING;

  IF NOT EXISTS (
    SELECT 1
    FROM chain.chain_dual_discovery_batches AS batch_state
    JOIN chain.chain_dual_discovery_block_observations AS block_a
      ON block_a.batch_id = batch_state.batch_id
     AND block_a.source_slot = 'A'
     AND block_a.block_number = transaction_row.block_number
     AND block_a.observation_fingerprint_sha256 =
       source_a_block_fingerprint
    JOIN chain.chain_dual_discovery_block_observations AS block_b
      ON block_b.batch_id = batch_state.batch_id
     AND block_b.source_slot = 'B'
     AND block_b.block_number = transaction_row.block_number
     AND block_b.observation_fingerprint_sha256 =
       source_b_block_fingerprint
    JOIN chain.chain_dual_discovery_event_observations AS event_a
      ON event_a.batch_id = batch_state.batch_id
     AND event_a.source_slot = 'A'
     AND event_a.blockchain_transaction_id = transaction_row.id
     AND event_a.observation_fingerprint_sha256 =
       source_a_event_fingerprint
    JOIN chain.chain_dual_discovery_event_observations AS event_b
      ON event_b.batch_id = batch_state.batch_id
     AND event_b.source_slot = 'B'
     AND event_b.blockchain_transaction_id = transaction_row.id
     AND event_b.observation_fingerprint_sha256 =
       source_b_event_fingerprint
    JOIN chain.chain_dual_discovery_event_decisions AS decision_state
      ON decision_state.batch_id = batch_state.batch_id
     AND decision_state.blockchain_transaction_id = transaction_row.id
     AND decision_state.source_a_observation_fingerprint_sha256 =
       source_a_event_fingerprint
     AND decision_state.source_b_observation_fingerprint_sha256 =
       source_b_event_fingerprint
    WHERE batch_state.batch_id = derived_batch_id
      AND batch_state.cursor_id = cursor_row.id
      AND batch_state.chain_asset_id = transaction_row.chain_asset_id
      AND batch_state.discovery_cohort_id = cohort_row.id
      AND batch_state.outcome_status = 'COMMITTED'
      AND batch_state.comparison_status = 'AGREED'
      AND batch_state.comparison_fingerprint_sha256 =
        comparison_fingerprint
      AND batch_state.batch_fingerprint_sha256 = batch_fingerprint
  ) THEN
    RAISE EXCEPTION 'conflicting V28 V3 legacy projection replay'
      USING ERRCODE = 'P2300';
  END IF;

  RETURN QUERY SELECT
    CASE WHEN inserted_rows = 1 THEN 'PROJECTED' ELSE 'REPLAYED' END,
    derived_batch_id,
    inserted_rows = 1;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._ensure_v28_exact_paid_v3_legacy_projection_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant.  The sole exact-paid facade will invoke this
-- unit before acquiring the frozen money lock chain.
