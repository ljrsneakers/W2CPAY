-- Schema57 source unit: V28 exact-paid V3 observations, provider manifests,
-- activation attestation and activation request authority. The caller supplies
-- only the protected invoice identity; every downstream identity is derived
-- while the preceding owner lock chain remains held.

SET LOCAL search_path = pg_catalog;
SET LOCAL check_function_bodies = on;
SET LOCAL ROLE w2cpay_fa_workflow_owner;

CREATE FUNCTION
w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_observation_activation_v1(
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
  source_a_provider_group_id uuid,
  source_b_provider_group_id uuid,
  source_a_provider_manifest_id uuid,
  source_b_provider_manifest_id uuid,
  activation_attestation_id uuid,
  activation_request_id uuid,
  activation_request_status text,
  manifest_a_approved_at timestamptz,
  manifest_a_valid_until timestamptz,
  manifest_b_approved_at timestamptz,
  manifest_b_valid_until timestamptz,
  activation_attestation_valid_from timestamptz,
  activation_attestation_valid_until timestamptz,
  activation_request_valid_from timestamptz,
  activation_request_valid_until timestamptz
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
  provenance record;
  observation_a record;
  observation_b record;
  observation_group_ids uuid[];
  observation_group_count integer;
  manifest_a record;
  manifest_b record;
  manifest_count integer;
  activation_attestation record;
  activation_request record;
BEGIN
  SELECT * INTO STRICT provenance
  FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2
    ._lock_v28_exact_paid_provenance_v1(
      p_invoice_id,
      p_expected_invoice_version
    );

  IF provenance.discovery_contract_version = 3 THEN
    -- Families 11 and 12: preserve the A/B order committed by aggregation.
    SELECT
      observation.id,
      observation.chain_asset_id,
      observation.provider_group_id,
      observation.provider_manifest_id,
      observation.scan_from_block,
      observation.scan_through_block,
      observation.payload_sha256
    INTO STRICT observation_a
    FROM chain.chain_discovery_observations_v3 AS observation
    WHERE observation.id = provenance.source_a_observation_id
    ORDER BY observation.id
    FOR SHARE OF observation;

    SELECT
      observation.id,
      observation.chain_asset_id,
      observation.provider_group_id,
      observation.provider_manifest_id,
      observation.scan_from_block,
      observation.scan_through_block,
      observation.payload_sha256
    INTO STRICT observation_b
    FROM chain.chain_discovery_observations_v3 AS observation
    WHERE observation.id = provenance.source_b_observation_id
    ORDER BY observation.id
    FOR SHARE OF observation;

    -- Family 13: canonical group order is independent from semantic A/B order.
    PERFORM provider_group.id
    FROM chain.chain_provider_groups AS provider_group
    WHERE provider_group.id IN (
      observation_a.provider_group_id,
      observation_b.provider_group_id
    )
    ORDER BY provider_group.id
    FOR SHARE OF provider_group;

    SELECT
      pg_catalog.array_agg(provider_group.id ORDER BY provider_group.id),
      count(*)
    INTO observation_group_ids, observation_group_count
    FROM chain.chain_provider_groups AS provider_group
    WHERE provider_group.id IN (
      observation_a.provider_group_id,
      observation_b.provider_group_id
    )
      AND provider_group.status = 'ACTIVE';

    -- Family 14: lock both immutable manifest rows in canonical UUID order.
    PERFORM provider_manifest.id
    FROM chain.chain_provider_manifests AS provider_manifest
    WHERE provider_manifest.id IN (
      observation_a.provider_manifest_id,
      observation_b.provider_manifest_id
    )
    ORDER BY provider_manifest.id
    FOR UPDATE OF provider_manifest;

    SELECT
      provider_manifest.id,
      provider_manifest.provider_group_id,
      provider_manifest.provider_group_config_version,
      provider_manifest.manifest_version,
      provider_manifest.operator_identity_sha256,
      provider_manifest.trust_root_sha256,
      provider_manifest.infrastructure_control_sha256,
      provider_manifest.manifest_payload_sha256,
      provider_manifest.approval_evidence_sha256,
      provider_manifest.approved_at,
      provider_manifest.valid_until
    INTO STRICT manifest_a
    FROM chain.chain_provider_manifests AS provider_manifest
    WHERE provider_manifest.id = observation_a.provider_manifest_id;

    SELECT
      provider_manifest.id,
      provider_manifest.provider_group_id,
      provider_manifest.provider_group_config_version,
      provider_manifest.manifest_version,
      provider_manifest.operator_identity_sha256,
      provider_manifest.trust_root_sha256,
      provider_manifest.infrastructure_control_sha256,
      provider_manifest.manifest_payload_sha256,
      provider_manifest.approval_evidence_sha256,
      provider_manifest.approved_at,
      provider_manifest.valid_until
    INTO STRICT manifest_b
    FROM chain.chain_provider_manifests AS provider_manifest
    WHERE provider_manifest.id = observation_b.provider_manifest_id;

    SELECT count(*) INTO manifest_count
    FROM chain.chain_provider_manifests AS provider_manifest
    WHERE provider_manifest.id IN (
      observation_a.provider_manifest_id,
      observation_b.provider_manifest_id
    );

    -- Families 15 and 16: the provenance-derived attestation selects the only
    -- request row. Both locks are exclusive because later authority decisions
    -- depend on the exact activation facts remaining stable through commit.
    SELECT
      attestation.id,
      attestation.request_id,
      attestation.provider_group_a_id,
      attestation.provider_manifest_a_id,
      attestation.provider_group_b_id,
      attestation.provider_manifest_b_id,
      attestation.independence_claim_sha256,
      attestation.infrastructure_evidence_sha256,
      attestation.test_report_sha256,
      attestation.valid_from,
      attestation.valid_until
    INTO STRICT activation_attestation
    FROM chain.chain_production_activation_attestations_v1 AS attestation
    WHERE attestation.id = provenance.activation_attestation_id
    ORDER BY attestation.id
    FOR UPDATE OF attestation;

    SELECT
      request.id,
      request.provider_group_a_id,
      request.provider_manifest_a_id,
      request.provider_group_b_id,
      request.provider_manifest_b_id,
      request.infrastructure_evidence_sha256,
      request.test_report_sha256,
      request.request_fingerprint_sha256,
      request.status,
      request.valid_from,
      request.valid_until
    INTO STRICT activation_request
    FROM chain.chain_activation_requests_v1 AS request
    WHERE request.id = activation_attestation.request_id
    ORDER BY request.id
    FOR UPDATE OF request;

    IF observation_a.id <> provenance.source_a_observation_id
      OR observation_b.id <> provenance.source_b_observation_id
      OR observation_a.id = observation_b.id
      OR observation_a.chain_asset_id <> provenance.chain_asset_id
      OR observation_b.chain_asset_id <> provenance.chain_asset_id
      OR observation_a.provider_group_id = observation_b.provider_group_id
      OR observation_a.provider_manifest_id = observation_b.provider_manifest_id
      OR observation_a.scan_from_block <> observation_b.scan_from_block
      OR observation_a.scan_through_block <> observation_b.scan_through_block
      OR observation_a.scan_through_block < observation_a.scan_from_block
      OR pg_catalog.octet_length(observation_a.payload_sha256) <> 32
      OR pg_catalog.octet_length(observation_b.payload_sha256) <> 32
      OR observation_group_count <> 2
      OR observation_group_ids <> provenance.provider_group_ids
      OR manifest_count <> 2
      OR manifest_a.id <> observation_a.provider_manifest_id
      OR manifest_b.id <> observation_b.provider_manifest_id
      OR manifest_a.provider_group_id <> observation_a.provider_group_id
      OR manifest_b.provider_group_id <> observation_b.provider_group_id
      OR NOT EXISTS (
        SELECT 1
        FROM chain.chain_provider_groups AS provider_group
        WHERE provider_group.id = manifest_a.provider_group_id
          AND provider_group.config_version =
            manifest_a.provider_group_config_version
      )
      OR NOT EXISTS (
        SELECT 1
        FROM chain.chain_provider_groups AS provider_group
        WHERE provider_group.id = manifest_b.provider_group_id
          AND provider_group.config_version =
            manifest_b.provider_group_config_version
      )
      OR manifest_a.manifest_version < 1
      OR manifest_b.manifest_version < 1
      OR pg_catalog.octet_length(manifest_a.operator_identity_sha256) <> 32
      OR pg_catalog.octet_length(manifest_a.trust_root_sha256) <> 32
      OR pg_catalog.octet_length(manifest_a.infrastructure_control_sha256) <> 32
      OR pg_catalog.octet_length(manifest_a.manifest_payload_sha256) <> 32
      OR pg_catalog.octet_length(manifest_a.approval_evidence_sha256) <> 32
      OR pg_catalog.octet_length(manifest_b.operator_identity_sha256) <> 32
      OR pg_catalog.octet_length(manifest_b.trust_root_sha256) <> 32
      OR pg_catalog.octet_length(manifest_b.infrastructure_control_sha256) <> 32
      OR pg_catalog.octet_length(manifest_b.manifest_payload_sha256) <> 32
      OR pg_catalog.octet_length(manifest_b.approval_evidence_sha256) <> 32
      OR manifest_a.valid_until <= manifest_a.approved_at
      OR manifest_b.valid_until <= manifest_b.approved_at
      OR activation_attestation.id <> provenance.activation_attestation_id
      OR activation_attestation.provider_group_a_id <>
        observation_a.provider_group_id
      OR activation_attestation.provider_manifest_a_id <>
        observation_a.provider_manifest_id
      OR activation_attestation.provider_group_b_id <>
        observation_b.provider_group_id
      OR activation_attestation.provider_manifest_b_id <>
        observation_b.provider_manifest_id
      OR activation_request.id <> activation_attestation.request_id
      OR activation_request.provider_group_a_id <>
        activation_attestation.provider_group_a_id
      OR activation_request.provider_manifest_a_id <>
        activation_attestation.provider_manifest_a_id
      OR activation_request.provider_group_b_id <>
        activation_attestation.provider_group_b_id
      OR activation_request.provider_manifest_b_id <>
        activation_attestation.provider_manifest_b_id
      OR activation_attestation.independence_claim_sha256 <>
        activation_request.request_fingerprint_sha256
      OR activation_attestation.infrastructure_evidence_sha256 <>
        activation_request.infrastructure_evidence_sha256
      OR activation_attestation.test_report_sha256 <>
        activation_request.test_report_sha256
      OR pg_catalog.octet_length(
        activation_attestation.independence_claim_sha256
      ) <> 32
      OR pg_catalog.octet_length(
        activation_attestation.infrastructure_evidence_sha256
      ) <> 32
      OR pg_catalog.octet_length(activation_attestation.test_report_sha256) <> 32
      OR activation_request.status <> 'ATTESTED'
      OR activation_attestation.valid_until <=
        activation_attestation.valid_from
      OR activation_request.valid_until <= activation_request.valid_from
    THEN
      RAISE EXCEPTION 'invalid V28 exact-paid V3 observation activation authority'
        USING ERRCODE = 'P2300';
    END IF;
  ELSE
    SELECT
      NULL::uuid AS id,
      NULL::uuid AS provider_group_id,
      NULL::uuid AS provider_manifest_id
    INTO observation_a;
    SELECT
      NULL::uuid AS id,
      NULL::uuid AS provider_group_id,
      NULL::uuid AS provider_manifest_id
    INTO observation_b;
    SELECT
      NULL::uuid AS id,
      NULL::timestamptz AS approved_at,
      NULL::timestamptz AS valid_until
    INTO manifest_a;
    SELECT
      NULL::uuid AS id,
      NULL::timestamptz AS approved_at,
      NULL::timestamptz AS valid_until
    INTO manifest_b;
    SELECT
      NULL::uuid AS id,
      NULL::timestamptz AS valid_from,
      NULL::timestamptz AS valid_until
    INTO activation_attestation;
    SELECT
      NULL::uuid AS id,
      NULL::text AS status,
      NULL::timestamptz AS valid_from,
      NULL::timestamptz AS valid_until
    INTO activation_request;
  END IF;

  RETURN QUERY SELECT
    provenance.chain_asset_id,
    provenance.blockchain_transaction_id,
    provenance.finality_decision_id,
    provenance.wallet_id,
    provenance.wallet_compliance_check_id,
    provenance.store_id,
    provenance.merchant_id,
    provenance.payment_intent_id,
    provenance.reservation_id,
    provenance.provider_group_ids,
    provenance.provider_ids,
    provenance.endpoint_ids,
    provenance.discovery_contract_version,
    provenance.discovery_provenance_transaction_id,
    provenance.discovery_aggregation_id,
    provenance.discovery_promotion_id,
    provenance.source_a_observation_id,
    provenance.source_b_observation_id,
    observation_a.provider_group_id,
    observation_b.provider_group_id,
    observation_a.provider_manifest_id,
    observation_b.provider_manifest_id,
    provenance.activation_attestation_id,
    activation_request.id,
    activation_request.status::text,
    manifest_a.approved_at,
    manifest_a.valid_until,
    manifest_b.approved_at,
    manifest_b.valid_until,
    activation_attestation.valid_from,
    activation_attestation.valid_until,
    activation_request.valid_from,
    activation_request.valid_until;
END
$function$;

REVOKE ALL ON FUNCTION
  w2cpay_finality_anchor_witness_workflow_authority_pg_v2._lock_v28_exact_paid_observation_activation_v1(uuid,bigint)
FROM PUBLIC;

-- Deliberately no runtime grant, no clock decision and no Schema54 mutation.
