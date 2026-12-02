\set ON_ERROR_STOP on

BEGIN;

CREATE SCHEMA finality_activation_fence_candidate;
REVOKE ALL ON SCHEMA finality_activation_fence_candidate FROM PUBLIC;

CREATE FUNCTION finality_activation_fence_candidate.digest_jsonb_v1(p_value jsonb)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT public.digest(pg_catalog.convert_to(p_value::text, 'UTF8'), 'sha256')
$$;

CREATE FUNCTION finality_activation_fence_candidate.test_digest_v1(p_value text)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT public.digest(pg_catalog.convert_to(p_value, 'UTF8'), 'sha256')
$$;

CREATE FUNCTION finality_activation_fence_candidate.is_sha256_v1(p_value bytea)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT p_value IS NOT NULL
     AND pg_catalog.octet_length(p_value) = 32
     AND p_value <> pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
$$;

CREATE TABLE finality_activation_fence_candidate.trust_fence (
  singleton boolean PRIMARY KEY CHECK (singleton),
  generation bigint NOT NULL CHECK (generation >= 1),
  updated_at timestamptz NOT NULL
);

INSERT INTO finality_activation_fence_candidate.trust_fence
  (singleton, generation, updated_at)
VALUES (true, 1, pg_catalog.clock_timestamp());

CREATE SEQUENCE finality_activation_fence_candidate.effect_sequence
  AS bigint START WITH 1 INCREMENT BY 1 NO CYCLE;

CREATE TABLE finality_activation_fence_candidate.external_receipts (
  id uuid PRIMARY KEY,
  activation_request_id uuid NOT NULL UNIQUE,
  activation_attestation_id uuid NOT NULL UNIQUE,
  activation_request_fingerprint bytea NOT NULL,
  activation_evidence_digest bytea NOT NULL,
  required_independent_groups integer NOT NULL
    CHECK (required_independent_groups BETWEEN 2 AND 5),
  source_a_id uuid NOT NULL UNIQUE,
  source_b_id uuid NOT NULL UNIQUE,
  group_a_id uuid NOT NULL UNIQUE,
  group_b_id uuid NOT NULL UNIQUE,
  group_a_config_version integer NOT NULL CHECK (group_a_config_version >= 1),
  group_b_config_version integer NOT NULL CHECK (group_b_config_version >= 1),
  manifest_a_id uuid NOT NULL UNIQUE,
  manifest_b_id uuid NOT NULL UNIQUE,
  manifest_a_version integer NOT NULL CHECK (manifest_a_version >= 1),
  manifest_b_version integer NOT NULL CHECK (manifest_b_version >= 1),
  provider_a_id uuid NOT NULL UNIQUE,
  provider_b_id uuid NOT NULL UNIQUE,
  endpoint_a_id uuid NOT NULL UNIQUE,
  endpoint_b_id uuid NOT NULL UNIQUE,
  principal_a name NOT NULL UNIQUE,
  principal_b name NOT NULL UNIQUE,
  binding_a_id uuid NOT NULL UNIQUE,
  binding_b_id uuid NOT NULL UNIQUE,
  legal_entity_a_sha256 bytea NOT NULL,
  legal_entity_b_sha256 bytea NOT NULL,
  dns_chain_a_sha256 bytea NOT NULL,
  dns_chain_b_sha256 bytea NOT NULL,
  resolved_ip_set_a_sha256 bytea NOT NULL,
  resolved_ip_set_b_sha256 bytea NOT NULL,
  asn_a bigint NOT NULL CHECK (asn_a > 0),
  asn_b bigint NOT NULL CHECK (asn_b > 0),
  cloud_account_a_sha256 bytea NOT NULL,
  cloud_account_b_sha256 bytea NOT NULL,
  egress_control_a_sha256 bytea NOT NULL,
  egress_control_b_sha256 bytea NOT NULL,
  backend_a_sha256 bytea NOT NULL,
  backend_b_sha256 bytea NOT NULL,
  credential_admin_a_sha256 bytea NOT NULL,
  credential_admin_b_sha256 bytea NOT NULL,
  billing_control_a_sha256 bytea NOT NULL,
  billing_control_b_sha256 bytea NOT NULL,
  deployment_control_a_sha256 bytea NOT NULL,
  deployment_control_b_sha256 bytea NOT NULL,
  reviewer_a_key_id varchar(128) NOT NULL UNIQUE,
  reviewer_b_key_id varchar(128) NOT NULL UNIQUE,
  reviewer_a_trust_root_sha256 bytea NOT NULL,
  reviewer_b_trust_root_sha256 bytea NOT NULL,
  reviewer_a_signature_sha256 bytea NOT NULL UNIQUE,
  reviewer_b_signature_sha256 bytea NOT NULL UNIQUE,
  security_approver_id uuid NOT NULL,
  operations_approver_id uuid NOT NULL,
  security_approval_evidence_sha256 bytea NOT NULL,
  operations_approval_evidence_sha256 bytea NOT NULL,
  canonical_bundle_sha256 bytea NOT NULL UNIQUE,
  external_verification_receipt_sha256 bytea NOT NULL UNIQUE,
  verifier_build_sha256 bytea NOT NULL,
  verification_policy_version integer NOT NULL CHECK (verification_policy_version >= 1),
  signature_verified boolean NOT NULL CHECK (signature_verified),
  live_binding_verified boolean NOT NULL CHECK (live_binding_verified),
  activation_valid_from timestamptz NOT NULL,
  activation_valid_until timestamptz NOT NULL,
  valid_from timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  record_digest bytea NOT NULL,
  created_at timestamptz NOT NULL,
  CHECK (source_a_id <> source_b_id),
  CHECK (group_a_id <> group_b_id),
  CHECK (manifest_a_id <> manifest_b_id),
  CHECK (provider_a_id <> provider_b_id),
  CHECK (endpoint_a_id <> endpoint_b_id),
  CHECK (principal_a <> principal_b),
  CHECK (binding_a_id <> binding_b_id),
  CHECK (legal_entity_a_sha256 <> legal_entity_b_sha256),
  CHECK (dns_chain_a_sha256 <> dns_chain_b_sha256),
  CHECK (resolved_ip_set_a_sha256 <> resolved_ip_set_b_sha256),
  CHECK (asn_a <> asn_b),
  CHECK (cloud_account_a_sha256 <> cloud_account_b_sha256),
  CHECK (egress_control_a_sha256 <> egress_control_b_sha256),
  CHECK (backend_a_sha256 <> backend_b_sha256),
  CHECK (credential_admin_a_sha256 <> credential_admin_b_sha256),
  CHECK (billing_control_a_sha256 <> billing_control_b_sha256),
  CHECK (deployment_control_a_sha256 <> deployment_control_b_sha256),
  CHECK (reviewer_a_key_id <> reviewer_b_key_id),
  CHECK (reviewer_a_trust_root_sha256 <> reviewer_b_trust_root_sha256),
  CHECK (reviewer_a_signature_sha256 <> reviewer_b_signature_sha256),
  CHECK (security_approver_id <> operations_approver_id),
  CHECK (security_approval_evidence_sha256 <>
         operations_approval_evidence_sha256),
  CHECK (activation_valid_until > activation_valid_from),
  CHECK (valid_until > valid_from),
  CHECK (created_at >= activation_valid_from),
  CHECK (created_at >= valid_from),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           activation_request_fingerprint)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           activation_evidence_digest)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           legal_entity_a_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           legal_entity_b_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           dns_chain_a_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           dns_chain_b_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           resolved_ip_set_a_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           resolved_ip_set_b_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           cloud_account_a_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           cloud_account_b_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           egress_control_a_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           egress_control_b_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           backend_a_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           backend_b_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           credential_admin_a_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           credential_admin_b_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           billing_control_a_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           billing_control_b_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           deployment_control_a_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           deployment_control_b_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           reviewer_a_trust_root_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           reviewer_b_trust_root_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           reviewer_a_signature_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           reviewer_b_signature_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           security_approval_evidence_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           operations_approval_evidence_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           canonical_bundle_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           external_verification_receipt_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           verifier_build_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(record_digest))
);

CREATE TABLE finality_activation_fence_candidate.source_states (
  id uuid PRIMARY KEY,
  external_receipt_id uuid NOT NULL
    REFERENCES finality_activation_fence_candidate.external_receipts(id)
    ON DELETE RESTRICT,
  source_slot char(1) NOT NULL CHECK (source_slot IN ('A', 'B')),
  group_id uuid NOT NULL UNIQUE,
  group_config_version integer NOT NULL CHECK (group_config_version >= 1),
  manifest_id uuid NOT NULL UNIQUE,
  manifest_version integer NOT NULL CHECK (manifest_version >= 1),
  provider_id uuid NOT NULL UNIQUE,
  endpoint_id uuid NOT NULL UNIQUE,
  principal_name name NOT NULL UNIQUE,
  binding_id uuid NOT NULL UNIQUE,
  deployment_control_sha256 bytea NOT NULL UNIQUE,
  credential_admin_sha256 bytea NOT NULL UNIQUE,
  active boolean NOT NULL CHECK (active),
  manifest_valid_until timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  UNIQUE (external_receipt_id, source_slot),
  CHECK (manifest_valid_until > created_at),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           deployment_control_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           credential_admin_sha256))
);

CREATE TABLE finality_activation_fence_candidate.finality_facts (
  decision_id uuid PRIMARY KEY,
  blockchain_transaction_id uuid NOT NULL UNIQUE,
  status varchar(16) NOT NULL CHECK (status IN ('PENDING', 'SATISFIED', 'CONFLICT')),
  policy_version integer NOT NULL CHECK (policy_version >= 1),
  required_independent_groups integer NOT NULL
    CHECK (required_independent_groups BETWEEN 2 AND 5),
  event_fingerprint_sha256 bytea NOT NULL,
  decided_at timestamptz NOT NULL,
  contradictory boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL,
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           event_fingerprint_sha256)),
  CHECK (decided_at >= created_at)
);

CREATE TABLE finality_activation_fence_candidate.decision_evidence (
  decision_id uuid NOT NULL
    REFERENCES finality_activation_fence_candidate.finality_facts(decision_id)
    ON DELETE RESTRICT,
  source_state_id uuid NOT NULL
    REFERENCES finality_activation_fence_candidate.source_states(id)
    ON DELETE RESTRICT,
  provider_group_id uuid NOT NULL,
  provider_manifest_id uuid NOT NULL,
  endpoint_id uuid NOT NULL,
  principal_name name NOT NULL,
  binding_id uuid NOT NULL,
  attestation_id uuid NOT NULL UNIQUE,
  event_fingerprint_sha256 bytea NOT NULL,
  receipt_success boolean NOT NULL,
  valid_until timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  PRIMARY KEY (decision_id, source_state_id),
  UNIQUE (decision_id, provider_group_id),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           event_fingerprint_sha256)),
  CHECK (valid_until > created_at)
);

CREATE TABLE finality_activation_fence_candidate.late_attestations (
  id uuid PRIMARY KEY,
  idempotency_key uuid UNIQUE,
  invalidation_id uuid,
  decision_id uuid NOT NULL
    REFERENCES finality_activation_fence_candidate.finality_facts(decision_id)
    ON DELETE RESTRICT,
  source_state_id uuid NOT NULL
    REFERENCES finality_activation_fence_candidate.source_states(id)
    ON DELETE RESTRICT,
  event_fingerprint_sha256 bytea NOT NULL,
  contradictory boolean NOT NULL,
  created_at timestamptz NOT NULL,
  CHECK ((contradictory AND idempotency_key IS NOT NULL
          AND invalidation_id IS NOT NULL)
      OR (NOT contradictory AND idempotency_key IS NULL
          AND invalidation_id IS NULL)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           event_fingerprint_sha256))
);

CREATE TABLE finality_activation_fence_candidate.decision_activation_bindings (
  decision_id uuid PRIMARY KEY
    REFERENCES finality_activation_fence_candidate.finality_facts(decision_id)
    ON DELETE RESTRICT,
  blockchain_transaction_id uuid NOT NULL UNIQUE,
  external_receipt_id uuid NOT NULL
    REFERENCES finality_activation_fence_candidate.external_receipts(id)
    ON DELETE RESTRICT,
  activation_request_id uuid NOT NULL,
  activation_attestation_id uuid NOT NULL,
  activation_request_fingerprint bytea NOT NULL,
  activation_evidence_digest bytea NOT NULL,
  activation_valid_from timestamptz NOT NULL,
  activation_valid_until timestamptz NOT NULL,
  policy_version integer NOT NULL,
  required_independent_groups integer NOT NULL CHECK (required_independent_groups = 2),
  source_state_ids uuid[] NOT NULL CHECK (cardinality(source_state_ids) = 2),
  provider_group_ids uuid[] NOT NULL CHECK (cardinality(provider_group_ids) = 2),
  provider_group_config_versions integer[] NOT NULL
    CHECK (cardinality(provider_group_config_versions) = 2),
  provider_manifest_ids uuid[] NOT NULL CHECK (cardinality(provider_manifest_ids) = 2),
  provider_manifest_versions integer[] NOT NULL
    CHECK (cardinality(provider_manifest_versions) = 2),
  endpoint_ids uuid[] NOT NULL CHECK (cardinality(endpoint_ids) = 2),
  principal_names name[] NOT NULL CHECK (cardinality(principal_names) = 2),
  binding_ids uuid[] NOT NULL CHECK (cardinality(binding_ids) = 2),
  deployment_control_sha256 bytea[] NOT NULL
    CHECK (cardinality(deployment_control_sha256) = 2),
  attestation_ids uuid[] NOT NULL CHECK (cardinality(attestation_ids) = 2),
  event_fingerprint_sha256 bytea NOT NULL,
  canonical_bundle_sha256 bytea NOT NULL,
  external_verification_receipt_sha256 bytea NOT NULL,
  external_receipt_record_digest bytea NOT NULL,
  verifier_build_sha256 bytea NOT NULL,
  verification_policy_version integer NOT NULL
    CHECK (verification_policy_version >= 1),
  external_receipt_valid_from timestamptz NOT NULL,
  external_receipt_valid_until timestamptz NOT NULL,
  reviewer_key_ids varchar(128)[] NOT NULL CHECK (cardinality(reviewer_key_ids) = 2),
  reviewer_trust_root_sha256 bytea[] NOT NULL
    CHECK (cardinality(reviewer_trust_root_sha256) = 2),
  reviewer_signature_sha256 bytea[] NOT NULL
    CHECK (cardinality(reviewer_signature_sha256) = 2),
  security_approver_id uuid NOT NULL,
  operations_approver_id uuid NOT NULL,
  security_approval_evidence_sha256 bytea NOT NULL,
  operations_approval_evidence_sha256 bytea NOT NULL,
  fact_snapshot_digest bytea NOT NULL,
  source_snapshot_digest bytea NOT NULL,
  evidence_snapshot_digest bytea NOT NULL,
  trust_generation bigint NOT NULL CHECK (trust_generation >= 1),
  validated_at timestamptz NOT NULL,
  binding_digest bytea NOT NULL UNIQUE,
  created_at timestamptz NOT NULL,
  CHECK (source_state_ids[1] <> source_state_ids[2]),
  CHECK (provider_group_ids[1] <> provider_group_ids[2]),
  CHECK (provider_manifest_ids[1] <> provider_manifest_ids[2]),
  CHECK (endpoint_ids[1] <> endpoint_ids[2]),
  CHECK (principal_names[1] <> principal_names[2]),
  CHECK (binding_ids[1] <> binding_ids[2]),
  CHECK (attestation_ids[1] <> attestation_ids[2]),
  CHECK (reviewer_key_ids[1] <> reviewer_key_ids[2]),
  CHECK (reviewer_trust_root_sha256[1] <> reviewer_trust_root_sha256[2]),
  CHECK (reviewer_signature_sha256[1] <> reviewer_signature_sha256[2]),
  CHECK (security_approver_id <> operations_approver_id),
  CHECK (security_approval_evidence_sha256 <>
         operations_approval_evidence_sha256),
  CHECK (activation_valid_until > activation_valid_from),
  CHECK (external_receipt_valid_until > external_receipt_valid_from),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           event_fingerprint_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           canonical_bundle_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           external_verification_receipt_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           activation_request_fingerprint)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           activation_evidence_digest)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           external_receipt_record_digest)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           verifier_build_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           fact_snapshot_digest)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           source_snapshot_digest)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           evidence_snapshot_digest)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(binding_digest)),
  CHECK (created_at = validated_at)
);

CREATE TABLE finality_activation_fence_candidate.settlement_effects (
  id uuid PRIMARY KEY,
  effect_sequence bigint NOT NULL UNIQUE
    DEFAULT nextval('finality_activation_fence_candidate.effect_sequence'),
  decision_id uuid NOT NULL UNIQUE
    REFERENCES finality_activation_fence_candidate.decision_activation_bindings(decision_id)
    ON DELETE RESTRICT,
  idempotency_key uuid NOT NULL UNIQUE,
  request_fingerprint_sha256 bytea NOT NULL,
  binding_digest bytea NOT NULL,
  trust_generation bigint NOT NULL CHECK (trust_generation >= 1),
  state varchar(24) NOT NULL
    CHECK (state IN ('PENDING', 'PROCESSING', 'PUBLISHED', 'ACKNOWLEDGED', 'HELD')),
  claimed_by uuid,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  published_at timestamptz,
  acknowledged_at timestamptz,
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           request_fingerprint_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(binding_digest)),
  CHECK (updated_at >= created_at),
  CHECK ((state = 'PENDING' AND claimed_by IS NULL AND published_at IS NULL
          AND acknowledged_at IS NULL)
      OR (state = 'PROCESSING' AND claimed_by IS NOT NULL
          AND published_at IS NULL AND acknowledged_at IS NULL)
      OR (state = 'PUBLISHED' AND claimed_by IS NOT NULL
          AND published_at IS NOT NULL AND acknowledged_at IS NULL)
      OR (state = 'ACKNOWLEDGED' AND claimed_by IS NOT NULL
          AND published_at IS NOT NULL AND acknowledged_at IS NOT NULL)
      OR (state = 'HELD' AND acknowledged_at IS NULL))
);

CREATE TABLE finality_activation_fence_candidate.trust_invalidations (
  id uuid PRIMARY KEY DEFAULT infra.uuid_v7(),
  idempotency_key uuid NOT NULL UNIQUE,
  cause_kind varchar(32) NOT NULL CHECK (cause_kind IN (
    'ACTIVATION', 'EXTERNAL_RECEIPT', 'PROVIDER_MANIFEST', 'PRINCIPAL',
    'COLLECTOR_BINDING', 'PROVIDER_GROUP', 'PROVIDER', 'ENDPOINT',
    'FINALITY_DECISION')),
  cause_id uuid NOT NULL,
  request_fingerprint_sha256 bytea NOT NULL,
  generation_before bigint NOT NULL CHECK (generation_before >= 1),
  generation_after bigint NOT NULL CHECK (generation_after = generation_before + 1),
  effect_upper_sequence bigint NOT NULL CHECK (effect_upper_sequence >= 0),
  examined_count bigint NOT NULL CHECK (examined_count >= 0),
  held_count bigint NOT NULL CHECK (held_count >= 0),
  in_flight_uncertain_count bigint NOT NULL CHECK (in_flight_uncertain_count >= 0),
  published_count bigint NOT NULL CHECK (published_count >= 0),
  acknowledged_count bigint NOT NULL CHECK (acknowledged_count >= 0),
  effect_set_digest bytea NOT NULL,
  receipt_digest bytea NOT NULL UNIQUE,
  created_at timestamptz NOT NULL,
  UNIQUE (cause_kind, cause_id),
  CHECK (examined_count = held_count + in_flight_uncertain_count +
          published_count + acknowledged_count),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(
           request_fingerprint_sha256)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(effect_set_digest)),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(receipt_digest))
);

ALTER TABLE finality_activation_fence_candidate.late_attestations
  ADD CONSTRAINT late_attestations_invalidation_fk
  FOREIGN KEY (invalidation_id)
  REFERENCES finality_activation_fence_candidate.trust_invalidations(id)
  ON DELETE RESTRICT;

CREATE TABLE finality_activation_fence_candidate.effect_dispositions (
  invalidation_id uuid NOT NULL
    REFERENCES finality_activation_fence_candidate.trust_invalidations(id)
    ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
  effect_id uuid NOT NULL
    REFERENCES finality_activation_fence_candidate.settlement_effects(id)
    ON DELETE RESTRICT,
  effect_sequence bigint NOT NULL,
  prior_state varchar(24) NOT NULL,
  classification varchar(32) NOT NULL CHECK (classification IN (
    'HELD', 'IN_FLIGHT_UNCERTAIN', 'PUBLISHED', 'ACKNOWLEDGED')),
  disposition_digest bytea NOT NULL,
  created_at timestamptz NOT NULL,
  PRIMARY KEY (invalidation_id, effect_id),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(disposition_digest))
);

CREATE TABLE finality_activation_fence_candidate.effect_admissions (
  effect_id uuid NOT NULL
    REFERENCES finality_activation_fence_candidate.settlement_effects(id)
    ON DELETE RESTRICT,
  action varchar(16) NOT NULL CHECK (action IN ('CLAIM', 'PUBLISH', 'ACK')),
  trust_generation bigint NOT NULL CHECK (trust_generation >= 1),
  admission_digest bytea NOT NULL,
  admitted_at timestamptz NOT NULL,
  PRIMARY KEY (effect_id, action),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(admission_digest))
);

CREATE TABLE finality_activation_fence_candidate.effect_admission_denials (
  effect_id uuid NOT NULL
    REFERENCES finality_activation_fence_candidate.settlement_effects(id)
    ON DELETE RESTRICT,
  reason varchar(32) NOT NULL CHECK (reason IN (
    'TRUST_CONTAINED', 'TRUST_INVALIDATED', 'PROVENANCE_MISMATCH',
    'ACTIVATION_NOT_CURRENT', 'RECEIPT_NOT_CURRENT',
    'MANIFEST_NOT_CURRENT', 'SOURCE_NOT_CURRENT')),
  observed_generation bigint NOT NULL CHECK (observed_generation >= 1),
  prior_state varchar(24) NOT NULL CHECK (prior_state IN (
    'PENDING', 'PROCESSING', 'PUBLISHED', 'ACKNOWLEDGED', 'HELD')),
  classification varchar(32) NOT NULL CHECK (classification IN (
    'HELD', 'IN_FLIGHT_UNCERTAIN', 'PUBLISHED', 'ACKNOWLEDGED')),
  denial_digest bytea NOT NULL,
  denied_at timestamptz NOT NULL,
  PRIMARY KEY (effect_id, reason),
  CHECK (finality_activation_fence_candidate.is_sha256_v1(denial_digest))
);

CREATE TABLE finality_activation_fence_candidate.historical_facts (
  id uuid PRIMARY KEY,
  decision_id uuid NOT NULL UNIQUE,
  evidence_pair_count integer NOT NULL CHECK (evidence_pair_count >= 0),
  activation_match_count integer NOT NULL CHECK (activation_match_count >= 0),
  source_currently_valid boolean NOT NULL,
  escaped_effect boolean NOT NULL,
  created_at timestamptz NOT NULL
);

COMMIT;

BEGIN;

CREATE FUNCTION finality_activation_fence_candidate.settle_v1(
  p_decision_id uuid,
  p_idempotency_key uuid)
RETURNS TABLE (
  result_effect_id uuid,
  result_effect_sequence bigint,
  result_trust_generation bigint,
  result_state text,
  result_replayed boolean)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
SET statement_timeout = '10s'
AS $function$
DECLARE
  fence finality_activation_fence_candidate.trust_fence%ROWTYPE;
  fact finality_activation_fence_candidate.finality_facts%ROWTYPE;
  receipt finality_activation_fence_candidate.external_receipts%ROWTYPE;
  existing_effect finality_activation_fence_candidate.settlement_effects%ROWTYPE;
  existing_binding finality_activation_fence_candidate.decision_activation_bindings%ROWTYPE;
  created_effect finality_activation_fence_candidate.settlement_effects%ROWTYPE;
  receipt_ids uuid[];
  source_ids uuid[];
  group_ids uuid[];
  group_versions integer[];
  manifest_ids uuid[];
  manifest_versions integer[];
  endpoint_ids_value uuid[];
  principals name[];
  binding_ids_value uuid[];
  deployment_digests bytea[];
  attestation_ids_value uuid[];
  evidence_count integer;
  source_count integer;
  evidence_valid boolean;
  source_matches_receipt boolean;
  evidence_matches_source boolean;
  now_value timestamptz;
  request_digest bytea;
  derived_binding_digest bytea;
  fact_snapshot_digest_value bytea;
  source_snapshot_digest_value bytea;
  evidence_snapshot_digest_value bytea;
  source_snapshot jsonb;
  evidence_snapshot jsonb;
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'finality settlement requires READ COMMITTED visibility';
  END IF;
  IF p_decision_id IS NULL OR p_idempotency_key IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = '22023',
      MESSAGE = 'settlement decision and idempotency key are required';
  END IF;
  request_digest := finality_activation_fence_candidate.digest_jsonb_v1(
    pg_catalog.jsonb_build_array(
      'W2CPAY_FINALITY_SETTLEMENT_REQUEST_V1', p_decision_id::text));

  SELECT * INTO STRICT fence
  FROM finality_activation_fence_candidate.trust_fence
  WHERE singleton
  FOR SHARE;

  -- The shared fence precedes every readback.  A nonblocking per-key
  -- transaction lock converts concurrent same-key calls into a bounded 40001
  -- retry instead of waiting under the fence or leaking a unique violation.
  IF NOT pg_catalog.pg_try_advisory_xact_lock(
    pg_catalog.hashtextextended(
      'W2CPAY_FINALITY_SETTLEMENT_IDEMPOTENCY_V1:' ||
      p_idempotency_key::text, 0))
  THEN
    RAISE EXCEPTION USING ERRCODE = '40001',
      MESSAGE = 'settlement idempotency key is busy; retry transaction';
  END IF;

  SELECT * INTO existing_effect
  FROM finality_activation_fence_candidate.settlement_effects
  WHERE idempotency_key = p_idempotency_key;
  IF FOUND THEN
    IF existing_effect.decision_id <> p_decision_id
       OR existing_effect.request_fingerprint_sha256 <> request_digest
    THEN
      RAISE EXCEPTION USING ERRCODE = 'W2E01',
        MESSAGE = 'settlement idempotency conflict';
    END IF;
    RETURN QUERY SELECT existing_effect.id, existing_effect.effect_sequence,
      existing_effect.trust_generation, existing_effect.state::text, true;
    RETURN;
  END IF;

  SELECT * INTO STRICT fact
  FROM finality_activation_fence_candidate.finality_facts
  WHERE decision_id = p_decision_id
  FOR UPDATE;

  SELECT * INTO existing_effect
  FROM finality_activation_fence_candidate.settlement_effects
  WHERE decision_id = fact.decision_id;
  IF FOUND THEN
    SELECT * INTO STRICT existing_binding
    FROM finality_activation_fence_candidate.decision_activation_bindings
    WHERE decision_id = fact.decision_id;
    IF existing_effect.request_fingerprint_sha256 <> request_digest THEN
      RAISE EXCEPTION USING ERRCODE = 'W2E01',
        MESSAGE = 'decision already settled under another request';
    END IF;
    RETURN QUERY SELECT existing_effect.id, existing_effect.effect_sequence,
      existing_effect.trust_generation, existing_effect.state::text, true;
    RETURN;
  END IF;

  IF fact.status <> 'SATISFIED'
     OR fact.contradictory
     OR fact.required_independent_groups <> 2
  THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'candidate settlement requires an exact two-source satisfied fact';
  END IF;

  PERFORM 1
  FROM finality_activation_fence_candidate.decision_evidence AS evidence
  WHERE evidence.decision_id = fact.decision_id
  ORDER BY evidence.provider_group_id, evidence.source_state_id
  FOR SHARE;

  PERFORM 1
  FROM finality_activation_fence_candidate.source_states AS source_state
  WHERE source_state.id IN (
    SELECT evidence.source_state_id
    FROM finality_activation_fence_candidate.decision_evidence AS evidence
    WHERE evidence.decision_id = fact.decision_id)
  ORDER BY source_state.group_id, source_state.id
  FOR SHARE;

  SELECT pg_catalog.array_agg(DISTINCT source_state.external_receipt_id)
  INTO receipt_ids
  FROM finality_activation_fence_candidate.decision_evidence AS evidence
  JOIN finality_activation_fence_candidate.source_states AS source_state
    ON source_state.id = evidence.source_state_id
  WHERE evidence.decision_id = fact.decision_id;
  IF coalesce(pg_catalog.cardinality(receipt_ids), 0) <> 1 THEN
    RAISE EXCEPTION USING ERRCODE = '23514',
      MESSAGE = 'selected finality evidence does not share one activation receipt';
  END IF;

  SELECT * INTO STRICT receipt
  FROM finality_activation_fence_candidate.external_receipts
  WHERE id = receipt_ids[1]
  FOR SHARE;

  SELECT pg_catalog.count(*)::integer,
         pg_catalog.array_agg(source_state.id ORDER BY source_state.group_id),
         pg_catalog.array_agg(source_state.group_id ORDER BY source_state.group_id),
         pg_catalog.array_agg(source_state.group_config_version ORDER BY source_state.group_id),
         pg_catalog.array_agg(source_state.manifest_id ORDER BY source_state.group_id),
         pg_catalog.array_agg(source_state.manifest_version ORDER BY source_state.group_id),
         pg_catalog.array_agg(source_state.endpoint_id ORDER BY source_state.group_id),
         pg_catalog.array_agg(source_state.principal_name ORDER BY source_state.group_id),
         pg_catalog.array_agg(source_state.binding_id ORDER BY source_state.group_id),
         pg_catalog.array_agg(source_state.deployment_control_sha256 ORDER BY source_state.group_id)
  INTO source_count, source_ids, group_ids, group_versions, manifest_ids,
       manifest_versions, endpoint_ids_value, principals, binding_ids_value,
       deployment_digests
  FROM finality_activation_fence_candidate.source_states AS source_state
  WHERE source_state.external_receipt_id = receipt.id;

  SELECT pg_catalog.count(*)::integer,
         pg_catalog.array_agg(evidence.attestation_id ORDER BY evidence.provider_group_id),
         pg_catalog.bool_and(
           evidence.receipt_success
           AND evidence.event_fingerprint_sha256 = fact.event_fingerprint_sha256
           AND evidence.valid_until > fact.decided_at
           AND evidence.created_at <= fact.decided_at)
  INTO evidence_count, attestation_ids_value, evidence_valid
  FROM finality_activation_fence_candidate.decision_evidence AS evidence
  WHERE evidence.decision_id = fact.decision_id;

  SELECT pg_catalog.bool_and(
    source_state.active
    AND source_state.created_at <= fact.decided_at
    AND source_state.manifest_valid_until > fact.decided_at
    AND ((source_state.source_slot = 'A'
      AND source_state.id = receipt.source_a_id
      AND source_state.group_id = receipt.group_a_id
      AND source_state.group_config_version = receipt.group_a_config_version
      AND source_state.manifest_id = receipt.manifest_a_id
      AND source_state.manifest_version = receipt.manifest_a_version
      AND source_state.provider_id = receipt.provider_a_id
      AND source_state.endpoint_id = receipt.endpoint_a_id
      AND source_state.principal_name = receipt.principal_a
      AND source_state.binding_id = receipt.binding_a_id
      AND source_state.deployment_control_sha256 =
          receipt.deployment_control_a_sha256
      AND source_state.credential_admin_sha256 =
          receipt.credential_admin_a_sha256)
    OR
    (source_state.source_slot = 'B'
      AND source_state.id = receipt.source_b_id
      AND source_state.group_id = receipt.group_b_id
      AND source_state.group_config_version = receipt.group_b_config_version
      AND source_state.manifest_id = receipt.manifest_b_id
      AND source_state.manifest_version = receipt.manifest_b_version
      AND source_state.provider_id = receipt.provider_b_id
      AND source_state.endpoint_id = receipt.endpoint_b_id
      AND source_state.principal_name = receipt.principal_b
      AND source_state.binding_id = receipt.binding_b_id
      AND source_state.deployment_control_sha256 =
          receipt.deployment_control_b_sha256
      AND source_state.credential_admin_sha256 =
          receipt.credential_admin_b_sha256)))
  INTO source_matches_receipt
  FROM finality_activation_fence_candidate.source_states AS source_state
  WHERE source_state.external_receipt_id = receipt.id;

  SELECT pg_catalog.bool_and(
    evidence.provider_group_id = source_state.group_id
    AND evidence.provider_manifest_id = source_state.manifest_id
    AND evidence.endpoint_id = source_state.endpoint_id
    AND evidence.principal_name = source_state.principal_name
    AND evidence.binding_id = source_state.binding_id)
  INTO evidence_matches_source
  FROM finality_activation_fence_candidate.decision_evidence AS evidence
  JOIN finality_activation_fence_candidate.source_states AS source_state
    ON source_state.id = evidence.source_state_id
  WHERE evidence.decision_id = fact.decision_id;

  fact_snapshot_digest_value :=
    finality_activation_fence_candidate.digest_jsonb_v1(
      pg_catalog.jsonb_build_array(
        'W2CPAY_FINALITY_FACT_SNAPSHOT_V1', fact.decision_id::text,
        fact.blockchain_transaction_id::text, fact.status,
        fact.policy_version::text, fact.required_independent_groups::text,
        pg_catalog.encode(fact.event_fingerprint_sha256, 'hex'),
        pg_catalog.floor(extract(epoch FROM fact.decided_at) *
          1000000)::bigint::text,
        fact.contradictory::text,
        pg_catalog.floor(extract(epoch FROM fact.created_at) *
          1000000)::bigint::text));

  SELECT pg_catalog.jsonb_agg(
    pg_catalog.jsonb_build_array(
      source_state.id::text, source_state.external_receipt_id::text,
      source_state.source_slot::text, source_state.group_id::text,
      source_state.group_config_version::text,
      source_state.manifest_id::text, source_state.manifest_version::text,
      source_state.provider_id::text, source_state.endpoint_id::text,
      source_state.principal_name::text, source_state.binding_id::text,
      pg_catalog.encode(source_state.deployment_control_sha256, 'hex'),
      pg_catalog.encode(source_state.credential_admin_sha256, 'hex'),
      source_state.active::text,
      pg_catalog.floor(extract(
        epoch FROM source_state.manifest_valid_until) * 1000000)::bigint::text,
      pg_catalog.floor(extract(epoch FROM source_state.created_at) *
        1000000)::bigint::text)
    ORDER BY source_state.group_id, source_state.id)
  INTO source_snapshot
  FROM finality_activation_fence_candidate.source_states AS source_state
  WHERE source_state.external_receipt_id = receipt.id;
  source_snapshot_digest_value :=
    finality_activation_fence_candidate.digest_jsonb_v1(
      pg_catalog.jsonb_build_array(
        'W2CPAY_FINALITY_SOURCE_SNAPSHOT_SET_V1', source_snapshot));

  SELECT pg_catalog.jsonb_agg(
    pg_catalog.jsonb_build_array(
      evidence.decision_id::text, evidence.source_state_id::text,
      evidence.provider_group_id::text,
      evidence.provider_manifest_id::text, evidence.endpoint_id::text,
      evidence.principal_name::text, evidence.binding_id::text,
      evidence.attestation_id::text,
      pg_catalog.encode(evidence.event_fingerprint_sha256, 'hex'),
      evidence.receipt_success::text,
      pg_catalog.floor(extract(epoch FROM evidence.valid_until) *
        1000000)::bigint::text,
      pg_catalog.floor(extract(epoch FROM evidence.created_at) *
        1000000)::bigint::text)
    ORDER BY evidence.provider_group_id, evidence.source_state_id)
  INTO evidence_snapshot
  FROM finality_activation_fence_candidate.decision_evidence AS evidence
  WHERE evidence.decision_id = fact.decision_id;
  evidence_snapshot_digest_value :=
    finality_activation_fence_candidate.digest_jsonb_v1(
      pg_catalog.jsonb_build_array(
        'W2CPAY_FINALITY_EVIDENCE_SNAPSHOT_SET_V1', evidence_snapshot));

  now_value := pg_catalog.clock_timestamp();
  IF source_count <> 2
     OR fact.decided_at > now_value
     OR evidence_count <> fact.required_independent_groups
     OR NOT coalesce(evidence_valid, false)
     OR NOT coalesce(source_matches_receipt, false)
     OR NOT coalesce(evidence_matches_source, false)
     OR receipt.required_independent_groups <> fact.required_independent_groups
     OR receipt.record_digest <>
        finality_activation_fence_candidate.digest_jsonb_v1(
          finality_activation_fence_candidate.external_receipt_record_v1(receipt))
     OR NOT receipt.signature_verified
     OR NOT receipt.live_binding_verified
     OR receipt.created_at > fact.decided_at
     OR receipt.activation_valid_from > fact.decided_at
     OR receipt.activation_valid_until <= fact.decided_at
     OR receipt.valid_from > fact.decided_at
     OR receipt.valid_until <= fact.decided_at
     OR receipt.activation_valid_from > now_value
     OR receipt.activation_valid_until <= now_value + interval '30 seconds'
     OR receipt.valid_from > now_value
     OR receipt.valid_until <= now_value + interval '30 seconds'
     OR EXISTS (
       SELECT 1
       FROM finality_activation_fence_candidate.source_states AS source_state
       WHERE source_state.external_receipt_id = receipt.id
         AND (NOT source_state.active
           OR source_state.manifest_valid_until <=
             now_value + interval '30 seconds'))
     OR EXISTS (
       SELECT 1
       FROM finality_activation_fence_candidate.late_attestations AS late
       WHERE late.decision_id = fact.decision_id
         AND late.contradictory)
     OR EXISTS (
       SELECT 1
       FROM finality_activation_fence_candidate.trust_invalidations AS invalidation
       WHERE (invalidation.cause_kind IN ('ACTIVATION', 'EXTERNAL_RECEIPT')
                AND invalidation.cause_id = receipt.id)
          OR (invalidation.cause_kind = 'FINALITY_DECISION'
                AND invalidation.cause_id = fact.decision_id)
          OR (invalidation.cause_kind NOT IN (
                'ACTIVATION', 'EXTERNAL_RECEIPT', 'FINALITY_DECISION')
                AND invalidation.cause_id = ANY(source_ids)))
  THEN
    RAISE EXCEPTION USING ERRCODE = '23514',
      MESSAGE = 'finality evidence lacks a current activation-bound independent quorum';
  END IF;

  derived_binding_digest :=
    finality_activation_fence_candidate.digest_jsonb_v1(
      pg_catalog.jsonb_build_array(
        'W2CPAY_FINALITY_ACTIVATION_BINDING_V1',
        fact.decision_id::text, fact.blockchain_transaction_id::text,
        receipt.id::text, receipt.activation_request_id::text,
        receipt.activation_attestation_id::text,
        pg_catalog.encode(receipt.activation_request_fingerprint, 'hex'),
        pg_catalog.encode(receipt.activation_evidence_digest, 'hex'),
        pg_catalog.floor(extract(
          epoch FROM receipt.activation_valid_from) *
          1000000)::bigint::text,
        pg_catalog.floor(extract(
          epoch FROM receipt.activation_valid_until) *
          1000000)::bigint::text,
        pg_catalog.floor(extract(epoch FROM receipt.valid_from) *
          1000000)::bigint::text,
        pg_catalog.floor(extract(epoch FROM receipt.valid_until) *
          1000000)::bigint::text,
        fact.policy_version::text, fact.required_independent_groups::text,
        pg_catalog.to_jsonb(source_ids), pg_catalog.to_jsonb(group_ids),
        pg_catalog.to_jsonb(group_versions), pg_catalog.to_jsonb(manifest_ids),
        pg_catalog.to_jsonb(manifest_versions),
        pg_catalog.to_jsonb(endpoint_ids_value), pg_catalog.to_jsonb(principals),
        pg_catalog.to_jsonb(binding_ids_value),
        pg_catalog.to_jsonb(deployment_digests),
        pg_catalog.to_jsonb(attestation_ids_value),
        pg_catalog.encode(fact.event_fingerprint_sha256, 'hex'),
        pg_catalog.encode(receipt.canonical_bundle_sha256, 'hex'),
        pg_catalog.encode(receipt.external_verification_receipt_sha256, 'hex'),
        pg_catalog.encode(receipt.record_digest, 'hex'),
        pg_catalog.encode(receipt.verifier_build_sha256, 'hex'),
        receipt.verification_policy_version::text,
        receipt.reviewer_a_key_id, receipt.reviewer_b_key_id,
        pg_catalog.encode(receipt.reviewer_a_trust_root_sha256, 'hex'),
        pg_catalog.encode(receipt.reviewer_b_trust_root_sha256, 'hex'),
        pg_catalog.encode(receipt.reviewer_a_signature_sha256, 'hex'),
        pg_catalog.encode(receipt.reviewer_b_signature_sha256, 'hex'),
        receipt.security_approver_id::text,
        receipt.operations_approver_id::text,
        pg_catalog.encode(receipt.security_approval_evidence_sha256, 'hex'),
        pg_catalog.encode(receipt.operations_approval_evidence_sha256, 'hex'),
        pg_catalog.encode(fact_snapshot_digest_value, 'hex'),
        pg_catalog.encode(source_snapshot_digest_value, 'hex'),
        pg_catalog.encode(evidence_snapshot_digest_value, 'hex'),
        fence.generation::text,
        pg_catalog.floor(extract(epoch FROM now_value) *
          1000000)::bigint::text));

  INSERT INTO finality_activation_fence_candidate.decision_activation_bindings (
    decision_id, blockchain_transaction_id, external_receipt_id,
    activation_request_id, activation_attestation_id,
    activation_request_fingerprint, activation_evidence_digest,
    activation_valid_from, activation_valid_until,
    policy_version, required_independent_groups, source_state_ids,
    provider_group_ids, provider_group_config_versions,
    provider_manifest_ids, provider_manifest_versions, endpoint_ids,
    principal_names, binding_ids, deployment_control_sha256, attestation_ids,
    event_fingerprint_sha256, canonical_bundle_sha256,
    external_verification_receipt_sha256, external_receipt_record_digest,
    verifier_build_sha256, verification_policy_version,
    external_receipt_valid_from, external_receipt_valid_until,
    reviewer_key_ids, reviewer_trust_root_sha256,
    reviewer_signature_sha256, security_approver_id,
    operations_approver_id, security_approval_evidence_sha256,
    operations_approval_evidence_sha256, fact_snapshot_digest,
    source_snapshot_digest, evidence_snapshot_digest,
    trust_generation, validated_at,
    binding_digest, created_at
  ) VALUES (
    fact.decision_id, fact.blockchain_transaction_id, receipt.id,
    receipt.activation_request_id, receipt.activation_attestation_id,
    receipt.activation_request_fingerprint, receipt.activation_evidence_digest,
    receipt.activation_valid_from, receipt.activation_valid_until,
    fact.policy_version, fact.required_independent_groups, source_ids,
    group_ids, group_versions, manifest_ids, manifest_versions,
    endpoint_ids_value, principals, binding_ids_value, deployment_digests,
    attestation_ids_value, fact.event_fingerprint_sha256,
    receipt.canonical_bundle_sha256,
    receipt.external_verification_receipt_sha256,
    receipt.record_digest, receipt.verifier_build_sha256,
    receipt.verification_policy_version, receipt.valid_from,
    receipt.valid_until,
    ARRAY[receipt.reviewer_a_key_id, receipt.reviewer_b_key_id]::varchar(128)[],
    ARRAY[receipt.reviewer_a_trust_root_sha256,
          receipt.reviewer_b_trust_root_sha256]::bytea[],
    ARRAY[receipt.reviewer_a_signature_sha256,
          receipt.reviewer_b_signature_sha256]::bytea[],
    receipt.security_approver_id, receipt.operations_approver_id,
    receipt.security_approval_evidence_sha256,
    receipt.operations_approval_evidence_sha256,
    fact_snapshot_digest_value, source_snapshot_digest_value,
    evidence_snapshot_digest_value,
    fence.generation, now_value, derived_binding_digest, now_value
  );

  INSERT INTO finality_activation_fence_candidate.settlement_effects (
    id, decision_id, idempotency_key, request_fingerprint_sha256,
    binding_digest, trust_generation, state, claimed_by,
    created_at, updated_at, published_at, acknowledged_at
  ) VALUES (
    infra.uuid_v7(), fact.decision_id, p_idempotency_key, request_digest,
    derived_binding_digest, fence.generation, 'PENDING', NULL,
    now_value, now_value, NULL, NULL
  ) RETURNING * INTO created_effect;

  RETURN QUERY SELECT created_effect.id, created_effect.effect_sequence,
    created_effect.trust_generation, created_effect.state::text, false;
END
$function$;

COMMIT;

BEGIN;

CREATE FUNCTION finality_activation_fence_candidate.reject_immutable_mutation_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '42501',
    MESSAGE = 'finality activation evidence is immutable';
END
$function$;

CREATE FUNCTION finality_activation_fence_candidate.prepare_trust_invalidation_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
AS $function$
DECLARE
  fence finality_activation_fence_candidate.trust_fence%ROWTYPE;
  effect_row finality_activation_fence_candidate.settlement_effects%ROWTYPE;
  classification_value varchar(32);
  effect_json jsonb;
  effect_digest bytea;
  now_value timestamptz;
  target_exists boolean;
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'trust invalidation requires READ COMMITTED visibility';
  END IF;
  SELECT * INTO STRICT fence
  FROM finality_activation_fence_candidate.trust_fence
  WHERE singleton
  FOR UPDATE;

  now_value := greatest(
    pg_catalog.clock_timestamp(), fence.updated_at + interval '1 microsecond');
  IF NEW.cause_kind IN ('ACTIVATION', 'EXTERNAL_RECEIPT') THEN
    SELECT EXISTS (
      SELECT 1
      FROM finality_activation_fence_candidate.external_receipts AS receipt
      WHERE receipt.id = NEW.cause_id)
    INTO target_exists;
  ELSIF NEW.cause_kind = 'FINALITY_DECISION' THEN
    SELECT EXISTS (
      SELECT 1
      FROM finality_activation_fence_candidate.finality_facts AS fact
      WHERE fact.decision_id = NEW.cause_id)
    INTO target_exists;
  ELSE
    SELECT EXISTS (
      SELECT 1
      FROM finality_activation_fence_candidate.source_states AS source_state
      WHERE source_state.id = NEW.cause_id)
    INTO target_exists;
  END IF;
  IF NOT target_exists THEN
    RAISE EXCEPTION USING ERRCODE = '23503',
      MESSAGE = 'trust invalidation target is absent';
  END IF;

  NEW.request_fingerprint_sha256 :=
    finality_activation_fence_candidate.digest_jsonb_v1(
      pg_catalog.jsonb_build_array(
        'W2CPAY_TRUST_INVALIDATION_REQUEST_V1',
        NEW.cause_kind, NEW.cause_id::text));
  NEW.generation_before := fence.generation;
  NEW.generation_after := fence.generation + 1;
  SELECT coalesce(pg_catalog.max(effect.effect_sequence), 0)
  INTO NEW.effect_upper_sequence
  FROM finality_activation_fence_candidate.settlement_effects AS effect;
  NEW.examined_count := 0;
  NEW.held_count := 0;
  NEW.in_flight_uncertain_count := 0;
  NEW.published_count := 0;
  NEW.acknowledged_count := 0;
  NEW.created_at := now_value;

  FOR effect_row IN
    SELECT effect.*
    FROM finality_activation_fence_candidate.settlement_effects AS effect
    JOIN finality_activation_fence_candidate.decision_activation_bindings AS binding
      ON binding.decision_id = effect.decision_id
    WHERE effect.effect_sequence <= NEW.effect_upper_sequence
      AND (
        (NEW.cause_kind IN ('ACTIVATION', 'EXTERNAL_RECEIPT')
          AND binding.external_receipt_id = NEW.cause_id)
        OR
        (NEW.cause_kind = 'FINALITY_DECISION'
          AND binding.decision_id = NEW.cause_id)
        OR
        (NEW.cause_kind NOT IN (
           'ACTIVATION', 'EXTERNAL_RECEIPT', 'FINALITY_DECISION')
          AND NEW.cause_id = ANY(binding.source_state_ids))
      )
    ORDER BY effect.effect_sequence, effect.id
    FOR UPDATE OF effect
  LOOP
    NEW.examined_count := NEW.examined_count + 1;
    classification_value := CASE effect_row.state
      WHEN 'PROCESSING' THEN 'IN_FLIGHT_UNCERTAIN'
      WHEN 'PUBLISHED' THEN 'PUBLISHED'
      WHEN 'ACKNOWLEDGED' THEN 'ACKNOWLEDGED'
      ELSE 'HELD'
    END;

    IF classification_value = 'HELD' THEN
      NEW.held_count := NEW.held_count + 1;
    ELSIF classification_value = 'IN_FLIGHT_UNCERTAIN' THEN
      NEW.in_flight_uncertain_count := NEW.in_flight_uncertain_count + 1;
    ELSIF classification_value = 'PUBLISHED' THEN
      NEW.published_count := NEW.published_count + 1;
    ELSE
      NEW.acknowledged_count := NEW.acknowledged_count + 1;
    END IF;

    INSERT INTO finality_activation_fence_candidate.effect_dispositions (
      invalidation_id, effect_id, effect_sequence, prior_state,
      classification, disposition_digest, created_at
    ) VALUES (
      NEW.id, effect_row.id, effect_row.effect_sequence, effect_row.state,
      classification_value,
      finality_activation_fence_candidate.digest_jsonb_v1(
        pg_catalog.jsonb_build_array(
          'W2CPAY_TRUST_EFFECT_DISPOSITION_V1', NEW.id::text,
          effect_row.id::text, effect_row.effect_sequence::text,
          effect_row.state, classification_value,
          NEW.generation_after::text)),
      now_value
    );

    IF effect_row.state IN ('PENDING', 'PROCESSING') THEN
      UPDATE finality_activation_fence_candidate.settlement_effects AS effect
      SET state = 'HELD',
          updated_at = greatest(
            now_value, effect_row.updated_at + interval '1 microsecond')
      WHERE effect.id = effect_row.id;
    END IF;
  END LOOP;

  SELECT coalesce(
    pg_catalog.jsonb_agg(
      pg_catalog.jsonb_build_array(
        disposition.effect_id::text,
        disposition.effect_sequence::text,
        disposition.prior_state,
        disposition.classification,
        pg_catalog.encode(disposition.disposition_digest, 'hex'))
      ORDER BY disposition.effect_sequence, disposition.effect_id),
    '[]'::jsonb)
  INTO effect_json
  FROM finality_activation_fence_candidate.effect_dispositions AS disposition
  WHERE disposition.invalidation_id = NEW.id;

  effect_digest := finality_activation_fence_candidate.digest_jsonb_v1(
    pg_catalog.jsonb_build_array(
      'W2CPAY_TRUST_INVALIDATION_EFFECT_SET_V1',
      NEW.effect_upper_sequence::text, effect_json));
  NEW.effect_set_digest := effect_digest;
  NEW.receipt_digest := finality_activation_fence_candidate.digest_jsonb_v1(
    pg_catalog.jsonb_build_array(
      'W2CPAY_TRUST_INVALIDATION_RECEIPT_V1', NEW.id::text,
      NEW.cause_kind, NEW.cause_id::text,
      pg_catalog.encode(NEW.request_fingerprint_sha256, 'hex'),
      NEW.generation_before::text, NEW.generation_after::text,
      NEW.effect_upper_sequence::text, NEW.examined_count::text,
      NEW.held_count::text, NEW.in_flight_uncertain_count::text,
      NEW.published_count::text, NEW.acknowledged_count::text,
      pg_catalog.encode(NEW.effect_set_digest, 'hex'),
      pg_catalog.floor(extract(epoch FROM now_value) *
        1000000)::bigint::text));

  UPDATE finality_activation_fence_candidate.trust_fence
  SET generation = NEW.generation_after,
      updated_at = now_value
  WHERE singleton;
  RETURN NEW;
END
$function$;

CREATE TRIGGER prepare_trust_invalidation
BEFORE INSERT ON finality_activation_fence_candidate.trust_invalidations
FOR EACH ROW
EXECUTE FUNCTION finality_activation_fence_candidate.prepare_trust_invalidation_v1();

CREATE TRIGGER trust_invalidations_immutable
BEFORE UPDATE OR DELETE ON finality_activation_fence_candidate.trust_invalidations
FOR EACH ROW
EXECUTE FUNCTION finality_activation_fence_candidate.reject_immutable_mutation_v1();
CREATE TRIGGER trust_invalidations_no_truncate
BEFORE TRUNCATE ON finality_activation_fence_candidate.trust_invalidations
FOR EACH STATEMENT
EXECUTE FUNCTION finality_activation_fence_candidate.reject_immutable_mutation_v1();

CREATE FUNCTION finality_activation_fence_candidate.invalidate_v1(
  p_cause_kind text,
  p_cause_id uuid,
  p_idempotency_key uuid)
RETURNS TABLE (
  result_invalidation_id uuid,
  result_generation_before bigint,
  result_generation_after bigint,
  result_effect_upper_sequence bigint,
  result_examined_count bigint,
  result_held_count bigint,
  result_in_flight_uncertain_count bigint,
  result_published_count bigint,
  result_acknowledged_count bigint,
  result_effect_set_digest bytea,
  result_replayed boolean)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
SET statement_timeout = '10s'
AS $function$
DECLARE
  existing finality_activation_fence_candidate.trust_invalidations%ROWTYPE;
  created finality_activation_fence_candidate.trust_invalidations%ROWTYPE;
  normalized_kind varchar(32);
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'trust invalidation requires READ COMMITTED visibility';
  END IF;
  normalized_kind := pg_catalog.upper(pg_catalog.btrim(p_cause_kind));
  IF p_cause_kind IS NULL OR p_cause_id IS NULL OR p_idempotency_key IS NULL
     OR normalized_kind NOT IN (
       'ACTIVATION', 'EXTERNAL_RECEIPT', 'PROVIDER_MANIFEST', 'PRINCIPAL',
       'COLLECTOR_BINDING', 'PROVIDER_GROUP', 'PROVIDER', 'ENDPOINT',
       'FINALITY_DECISION')
  THEN
    RAISE EXCEPTION USING ERRCODE = '22023',
      MESSAGE = 'invalid trust invalidation request';
  END IF;

  -- Serialize idempotency and cause-key lookups before the defensive INSERT
  -- trigger repeats the same exclusive fence lock for direct-DML callers.
  PERFORM 1
  FROM finality_activation_fence_candidate.trust_fence
  WHERE singleton
  FOR UPDATE;

  SELECT * INTO existing
  FROM finality_activation_fence_candidate.trust_invalidations
  WHERE idempotency_key = p_idempotency_key;
  IF FOUND THEN
    IF existing.cause_kind <> normalized_kind
       OR existing.cause_id <> p_cause_id
    THEN
      RAISE EXCEPTION USING ERRCODE = 'W2E01',
        MESSAGE = 'trust invalidation idempotency conflict';
    END IF;
    RETURN QUERY SELECT existing.id, existing.generation_before,
      existing.generation_after, existing.effect_upper_sequence,
      existing.examined_count, existing.held_count,
      existing.in_flight_uncertain_count, existing.published_count,
      existing.acknowledged_count, existing.effect_set_digest, true;
    RETURN;
  END IF;

  SELECT * INTO existing
  FROM finality_activation_fence_candidate.trust_invalidations
  WHERE cause_kind = normalized_kind AND cause_id = p_cause_id;
  IF FOUND THEN
    RETURN QUERY SELECT existing.id, existing.generation_before,
      existing.generation_after, existing.effect_upper_sequence,
      existing.examined_count, existing.held_count,
      existing.in_flight_uncertain_count, existing.published_count,
      existing.acknowledged_count, existing.effect_set_digest, true;
    RETURN;
  END IF;

  INSERT INTO finality_activation_fence_candidate.trust_invalidations (
    idempotency_key, cause_kind, cause_id,
    request_fingerprint_sha256, generation_before, generation_after,
    effect_upper_sequence, examined_count, held_count,
    in_flight_uncertain_count, published_count, acknowledged_count,
    effect_set_digest, receipt_digest, created_at
  ) VALUES (
    p_idempotency_key, normalized_kind, p_cause_id,
    pg_catalog.decode(pg_catalog.repeat('01', 32), 'hex'), 1, 2,
    0, 0, 0, 0, 0, 0,
    pg_catalog.decode(pg_catalog.repeat('01', 32), 'hex'),
    pg_catalog.decode(pg_catalog.repeat('01', 32), 'hex'),
    pg_catalog.clock_timestamp()
  ) RETURNING * INTO created;

  RETURN QUERY SELECT created.id, created.generation_before,
    created.generation_after, created.effect_upper_sequence,
    created.examined_count, created.held_count,
    created.in_flight_uncertain_count, created.published_count,
    created.acknowledged_count, created.effect_set_digest, false;
END
$function$;

CREATE FUNCTION finality_activation_fence_candidate.record_late_contradiction_v1(
  p_decision_id uuid,
  p_source_state_id uuid,
  p_event_fingerprint_sha256 bytea,
  p_idempotency_key uuid)
RETURNS TABLE (
  result_late_attestation_id uuid,
  result_invalidation_id uuid,
  result_generation_after bigint,
  result_replayed boolean)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
SET statement_timeout = '10s'
AS $function$
DECLARE
  existing finality_activation_fence_candidate.late_attestations%ROWTYPE;
  fact finality_activation_fence_candidate.finality_facts%ROWTYPE;
  created_id uuid;
  invalidation_id_value uuid;
  generation_after_value bigint;
  invalidation_replayed boolean;
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'late contradiction requires READ COMMITTED visibility';
  END IF;
  IF p_decision_id IS NULL OR p_source_state_id IS NULL
     OR p_idempotency_key IS NULL
     OR p_event_fingerprint_sha256 IS NULL
     OR NOT finality_activation_fence_candidate.is_sha256_v1(
       p_event_fingerprint_sha256)
  THEN
    RAISE EXCEPTION USING ERRCODE = '22023',
      MESSAGE = 'invalid late contradiction request';
  END IF;

  PERFORM 1
  FROM finality_activation_fence_candidate.trust_fence
  WHERE singleton
  FOR UPDATE;

  SELECT * INTO existing
  FROM finality_activation_fence_candidate.late_attestations
  WHERE idempotency_key = p_idempotency_key;
  IF FOUND THEN
    IF existing.decision_id <> p_decision_id
       OR existing.source_state_id <> p_source_state_id
       OR existing.event_fingerprint_sha256 <> p_event_fingerprint_sha256
       OR NOT existing.contradictory
    THEN
      RAISE EXCEPTION USING ERRCODE = 'W2E01',
        MESSAGE = 'late contradiction idempotency conflict';
    END IF;
    SELECT invalidation.id, invalidation.generation_after
    INTO STRICT invalidation_id_value, generation_after_value
    FROM finality_activation_fence_candidate.trust_invalidations AS invalidation
    WHERE invalidation.id = existing.invalidation_id
      AND invalidation.cause_kind = 'FINALITY_DECISION'
      AND invalidation.cause_id = p_decision_id;
    RETURN QUERY SELECT existing.id, invalidation_id_value,
      generation_after_value, true;
    RETURN;
  END IF;

  SELECT * INTO STRICT fact
  FROM finality_activation_fence_candidate.finality_facts
  WHERE decision_id = p_decision_id;
  IF fact.event_fingerprint_sha256 = p_event_fingerprint_sha256
     OR NOT EXISTS (
       SELECT 1
       FROM finality_activation_fence_candidate.decision_evidence AS evidence
       WHERE evidence.decision_id = p_decision_id
         AND evidence.source_state_id = p_source_state_id)
  THEN
    RAISE EXCEPTION USING ERRCODE = '23514',
      MESSAGE = 'late contradiction must conflict with selected decision evidence';
  END IF;

  SELECT invalidation_result.result_invalidation_id,
    invalidation_result.result_generation_after,
    invalidation_result.result_replayed
  INTO STRICT invalidation_id_value, generation_after_value,
    invalidation_replayed
  FROM finality_activation_fence_candidate.invalidate_v1(
    'FINALITY_DECISION', p_decision_id, p_idempotency_key)
    AS invalidation_result;

  created_id := infra.uuid_v7();
  INSERT INTO finality_activation_fence_candidate.late_attestations (
    id, idempotency_key, invalidation_id, decision_id, source_state_id,
    event_fingerprint_sha256, contradictory, created_at
  ) VALUES (
    created_id, p_idempotency_key, invalidation_id_value,
    p_decision_id, p_source_state_id, p_event_fingerprint_sha256,
    true, pg_catalog.clock_timestamp()
  );

  RETURN QUERY SELECT created_id, invalidation_id_value,
    generation_after_value, false;
END
$function$;

COMMIT;

BEGIN;

CREATE FUNCTION finality_activation_fence_candidate.external_receipt_record_v1(
  p_receipt finality_activation_fence_candidate.external_receipts)
RETURNS jsonb
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
  RETURN pg_catalog.jsonb_build_array(
    'W2CPAY_FINALITY_EXTERNAL_RECEIPT_RECORD_V1',
    p_receipt.id::text,
    p_receipt.activation_request_id::text,
    p_receipt.activation_attestation_id::text,
    pg_catalog.encode(p_receipt.activation_request_fingerprint, 'hex'),
    pg_catalog.encode(p_receipt.activation_evidence_digest, 'hex'),
    p_receipt.required_independent_groups::text,
    p_receipt.source_a_id::text, p_receipt.source_b_id::text,
    p_receipt.group_a_id::text, p_receipt.group_b_id::text,
    p_receipt.group_a_config_version::text,
    p_receipt.group_b_config_version::text,
    p_receipt.manifest_a_id::text, p_receipt.manifest_b_id::text,
    p_receipt.manifest_a_version::text, p_receipt.manifest_b_version::text,
    p_receipt.provider_a_id::text, p_receipt.provider_b_id::text,
    p_receipt.endpoint_a_id::text, p_receipt.endpoint_b_id::text,
    p_receipt.principal_a::text, p_receipt.principal_b::text,
    p_receipt.binding_a_id::text, p_receipt.binding_b_id::text,
    pg_catalog.encode(p_receipt.legal_entity_a_sha256, 'hex'),
    pg_catalog.encode(p_receipt.legal_entity_b_sha256, 'hex'),
    pg_catalog.encode(p_receipt.dns_chain_a_sha256, 'hex'),
    pg_catalog.encode(p_receipt.dns_chain_b_sha256, 'hex'),
    pg_catalog.encode(p_receipt.resolved_ip_set_a_sha256, 'hex'),
    pg_catalog.encode(p_receipt.resolved_ip_set_b_sha256, 'hex'),
    p_receipt.asn_a::text, p_receipt.asn_b::text,
    pg_catalog.encode(p_receipt.cloud_account_a_sha256, 'hex'),
    pg_catalog.encode(p_receipt.cloud_account_b_sha256, 'hex'),
    pg_catalog.encode(p_receipt.egress_control_a_sha256, 'hex'),
    pg_catalog.encode(p_receipt.egress_control_b_sha256, 'hex'),
    pg_catalog.encode(p_receipt.backend_a_sha256, 'hex'),
    pg_catalog.encode(p_receipt.backend_b_sha256, 'hex'),
    pg_catalog.encode(p_receipt.credential_admin_a_sha256, 'hex'),
    pg_catalog.encode(p_receipt.credential_admin_b_sha256, 'hex'),
    pg_catalog.encode(p_receipt.billing_control_a_sha256, 'hex'),
    pg_catalog.encode(p_receipt.billing_control_b_sha256, 'hex'),
    pg_catalog.encode(p_receipt.deployment_control_a_sha256, 'hex'),
    pg_catalog.encode(p_receipt.deployment_control_b_sha256, 'hex'),
    p_receipt.reviewer_a_key_id, p_receipt.reviewer_b_key_id,
    pg_catalog.encode(p_receipt.reviewer_a_trust_root_sha256, 'hex'),
    pg_catalog.encode(p_receipt.reviewer_b_trust_root_sha256, 'hex'),
    pg_catalog.encode(p_receipt.reviewer_a_signature_sha256, 'hex'),
    pg_catalog.encode(p_receipt.reviewer_b_signature_sha256, 'hex'),
    p_receipt.security_approver_id::text,
    p_receipt.operations_approver_id::text,
    pg_catalog.encode(p_receipt.security_approval_evidence_sha256, 'hex'),
    pg_catalog.encode(p_receipt.operations_approval_evidence_sha256, 'hex'),
    pg_catalog.encode(p_receipt.canonical_bundle_sha256, 'hex'),
    pg_catalog.encode(p_receipt.external_verification_receipt_sha256, 'hex'),
    pg_catalog.encode(p_receipt.verifier_build_sha256, 'hex'),
    p_receipt.verification_policy_version::text,
    p_receipt.signature_verified::text,
    p_receipt.live_binding_verified::text,
    pg_catalog.floor(extract(
      epoch FROM p_receipt.activation_valid_from) *
      1000000)::bigint::text,
    pg_catalog.floor(extract(
      epoch FROM p_receipt.activation_valid_until) *
      1000000)::bigint::text,
    pg_catalog.floor(extract(epoch FROM p_receipt.valid_from) *
      1000000)::bigint::text,
    pg_catalog.floor(extract(epoch FROM p_receipt.valid_until) *
      1000000)::bigint::text,
    pg_catalog.floor(extract(epoch FROM p_receipt.created_at) *
      1000000)::bigint::text
  );
END
$function$;

CREATE FUNCTION finality_activation_fence_candidate.derive_external_receipt_record_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
AS $function$
BEGIN
  NEW.record_digest := finality_activation_fence_candidate.digest_jsonb_v1(
    finality_activation_fence_candidate.external_receipt_record_v1(NEW));
  RETURN NEW;
END
$function$;

CREATE TRIGGER derive_external_receipt_record
BEFORE INSERT ON finality_activation_fence_candidate.external_receipts
FOR EACH ROW
EXECUTE FUNCTION finality_activation_fence_candidate.derive_external_receipt_record_v1();

CREATE FUNCTION finality_activation_fence_candidate.guard_trust_fence_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
  IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'trust fence cannot be removed';
  END IF;
  IF pg_catalog.pg_trigger_depth() <> 2 THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'trust fence advances only inside invalidation containment';
  END IF;
  IF NEW.singleton IS DISTINCT FROM OLD.singleton
     OR NEW.generation <> OLD.generation + 1
     OR NEW.updated_at <= OLD.updated_at
  THEN
    RAISE EXCEPTION USING ERRCODE = '23514',
      MESSAGE = 'trust fence transition must advance exactly one generation';
  END IF;
  RETURN NEW;
END
$function$;

CREATE TRIGGER guard_trust_fence
BEFORE UPDATE OR DELETE ON finality_activation_fence_candidate.trust_fence
FOR EACH ROW
EXECUTE FUNCTION finality_activation_fence_candidate.guard_trust_fence_v1();
CREATE TRIGGER reject_trust_fence_truncate
BEFORE TRUNCATE ON finality_activation_fence_candidate.trust_fence
FOR EACH STATEMENT
EXECUTE FUNCTION finality_activation_fence_candidate.guard_trust_fence_v1();

CREATE FUNCTION finality_activation_fence_candidate.guard_settlement_effect_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $function$
BEGIN
  IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'settlement effect cannot be removed';
  END IF;
  IF ROW(NEW.id, NEW.effect_sequence, NEW.decision_id, NEW.idempotency_key,
         NEW.request_fingerprint_sha256, NEW.binding_digest,
         NEW.trust_generation, NEW.created_at)
     IS DISTINCT FROM
     ROW(OLD.id, OLD.effect_sequence, OLD.decision_id, OLD.idempotency_key,
         OLD.request_fingerprint_sha256, OLD.binding_digest,
         OLD.trust_generation, OLD.created_at)
  THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'settlement effect identity is immutable';
  END IF;
  IF NOT (
       (OLD.state = 'PENDING' AND NEW.state IN ('PROCESSING', 'HELD'))
    OR (OLD.state = 'PROCESSING' AND NEW.state IN ('PUBLISHED', 'HELD'))
    OR (OLD.state = 'PUBLISHED' AND NEW.state = 'ACKNOWLEDGED')
  ) OR NEW.updated_at <= OLD.updated_at
  THEN
    RAISE EXCEPTION USING ERRCODE = '23514',
      MESSAGE = 'invalid settlement effect transition';
  END IF;
  RETURN NEW;
END
$function$;

CREATE TRIGGER guard_settlement_effect
BEFORE UPDATE OR DELETE ON finality_activation_fence_candidate.settlement_effects
FOR EACH ROW
EXECUTE FUNCTION finality_activation_fence_candidate.guard_settlement_effect_v1();
CREATE TRIGGER reject_settlement_effect_truncate
BEFORE TRUNCATE ON finality_activation_fence_candidate.settlement_effects
FOR EACH STATEMENT
EXECUTE FUNCTION finality_activation_fence_candidate.guard_settlement_effect_v1();

DO $immutable_guards$
DECLARE
  relation_name text;
BEGIN
  FOREACH relation_name IN ARRAY ARRAY[
    'external_receipts', 'source_states', 'finality_facts',
    'decision_evidence', 'late_attestations',
    'decision_activation_bindings', 'effect_dispositions',
    'effect_admissions', 'effect_admission_denials', 'historical_facts'
  ]
  LOOP
    EXECUTE pg_catalog.format(
      'CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON ' ||
      'finality_activation_fence_candidate.%I FOR EACH ROW ' ||
      'EXECUTE FUNCTION finality_activation_fence_candidate.' ||
      'reject_immutable_mutation_v1()',
      relation_name || '_immutable', relation_name);
    EXECUTE pg_catalog.format(
      'CREATE TRIGGER %I BEFORE TRUNCATE ON ' ||
      'finality_activation_fence_candidate.%I FOR EACH STATEMENT ' ||
      'EXECUTE FUNCTION finality_activation_fence_candidate.' ||
      'reject_immutable_mutation_v1()',
      relation_name || '_no_truncate', relation_name);
  END LOOP;
END
$immutable_guards$;

COMMIT;

BEGIN;

CREATE FUNCTION finality_activation_fence_candidate.outbound_admit_v1(
  p_effect_id uuid,
  p_action text)
RETURNS TABLE (
  result_effect_id uuid,
  result_state text,
  result_trust_generation bigint,
  result_replayed boolean,
  result_authorized boolean)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
SET statement_timeout = '10s'
AS $function$
DECLARE
  fence finality_activation_fence_candidate.trust_fence%ROWTYPE;
  effect finality_activation_fence_candidate.settlement_effects%ROWTYPE;
  binding finality_activation_fence_candidate.decision_activation_bindings%ROWTYPE;
  receipt finality_activation_fence_candidate.external_receipts%ROWTYPE;
  normalized_action varchar(16);
  target_state varchar(24);
  now_value timestamptz;
  existing_admission finality_activation_fence_candidate.effect_admissions%ROWTYPE;
  denial_reason varchar(32);
  denial_classification varchar(32);
  denial_inserted integer;
BEGIN
  IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION USING ERRCODE = '55000',
      MESSAGE = 'outbound admission requires READ COMMITTED visibility';
  END IF;
  normalized_action := pg_catalog.upper(pg_catalog.btrim(p_action));
  IF p_effect_id IS NULL OR p_action IS NULL
     OR normalized_action NOT IN ('CLAIM', 'PUBLISH', 'ACK') THEN
    RAISE EXCEPTION USING ERRCODE = '22023',
      MESSAGE = 'invalid outbound admission request';
  END IF;
  target_state := CASE normalized_action
    WHEN 'CLAIM' THEN 'PROCESSING'
    WHEN 'PUBLISH' THEN 'PUBLISHED'
    ELSE 'ACKNOWLEDGED'
  END;

  SELECT * INTO STRICT fence
  FROM finality_activation_fence_candidate.trust_fence
  WHERE singleton
  FOR SHARE;
  SELECT * INTO STRICT effect
  FROM finality_activation_fence_candidate.settlement_effects
  WHERE id = p_effect_id
  FOR UPDATE;
  SELECT * INTO STRICT binding
  FROM finality_activation_fence_candidate.decision_activation_bindings
  WHERE decision_id = effect.decision_id
  FOR SHARE;
  SELECT * INTO STRICT receipt
  FROM finality_activation_fence_candidate.external_receipts
  WHERE id = binding.external_receipt_id
  FOR SHARE;
  PERFORM 1
  FROM finality_activation_fence_candidate.source_states AS source_state
  WHERE source_state.id = ANY(binding.source_state_ids)
  ORDER BY source_state.group_id, source_state.id
  FOR SHARE;

  now_value := greatest(
    pg_catalog.clock_timestamp(), effect.updated_at + interval '1 microsecond');
  IF effect.state = 'HELD'
     OR EXISTS (
       SELECT 1
       FROM finality_activation_fence_candidate.effect_dispositions AS disposition
       WHERE disposition.effect_id = effect.id)
  THEN
    denial_reason := 'TRUST_CONTAINED';
  ELSIF EXISTS (
    SELECT 1
    FROM finality_activation_fence_candidate.trust_invalidations AS invalidation
    WHERE (invalidation.cause_kind IN ('ACTIVATION', 'EXTERNAL_RECEIPT')
             AND invalidation.cause_id = receipt.id)
       OR (invalidation.cause_kind = 'FINALITY_DECISION'
             AND invalidation.cause_id = binding.decision_id)
       OR (invalidation.cause_kind NOT IN (
             'ACTIVATION', 'EXTERNAL_RECEIPT', 'FINALITY_DECISION')
             AND invalidation.cause_id = ANY(binding.source_state_ids)))
  THEN
    denial_reason := 'TRUST_INVALIDATED';
  ELSIF effect.binding_digest IS DISTINCT FROM binding.binding_digest
     OR effect.trust_generation <> binding.trust_generation
     OR receipt.record_digest <>
        finality_activation_fence_candidate.digest_jsonb_v1(
          finality_activation_fence_candidate.external_receipt_record_v1(receipt))
     OR ROW(
          binding.activation_request_id,
          binding.activation_attestation_id,
          binding.activation_request_fingerprint,
          binding.activation_evidence_digest,
          binding.activation_valid_from,
          binding.activation_valid_until,
          binding.external_verification_receipt_sha256,
          binding.external_receipt_record_digest,
          binding.verifier_build_sha256,
          binding.verification_policy_version,
          binding.external_receipt_valid_from,
          binding.external_receipt_valid_until,
          binding.reviewer_key_ids,
          binding.reviewer_trust_root_sha256,
          binding.reviewer_signature_sha256,
          binding.security_approver_id,
          binding.operations_approver_id,
          binding.security_approval_evidence_sha256,
          binding.operations_approval_evidence_sha256)
        IS DISTINCT FROM ROW(
          receipt.activation_request_id,
          receipt.activation_attestation_id,
          receipt.activation_request_fingerprint,
          receipt.activation_evidence_digest,
          receipt.activation_valid_from,
          receipt.activation_valid_until,
          receipt.external_verification_receipt_sha256,
          receipt.record_digest,
          receipt.verifier_build_sha256,
          receipt.verification_policy_version,
          receipt.valid_from,
          receipt.valid_until,
          ARRAY[receipt.reviewer_a_key_id,
                receipt.reviewer_b_key_id]::varchar(128)[],
          ARRAY[receipt.reviewer_a_trust_root_sha256,
                receipt.reviewer_b_trust_root_sha256]::bytea[],
          ARRAY[receipt.reviewer_a_signature_sha256,
                receipt.reviewer_b_signature_sha256]::bytea[],
          receipt.security_approver_id,
          receipt.operations_approver_id,
          receipt.security_approval_evidence_sha256,
          receipt.operations_approval_evidence_sha256)
  THEN
    denial_reason := 'PROVENANCE_MISMATCH';
  ELSIF receipt.activation_valid_from > now_value
     OR receipt.activation_valid_until <= now_value + interval '30 seconds'
  THEN
    denial_reason := 'ACTIVATION_NOT_CURRENT';
  ELSIF receipt.valid_from > now_value
     OR receipt.valid_until <= now_value + interval '30 seconds'
  THEN
    denial_reason := 'RECEIPT_NOT_CURRENT';
  ELSIF EXISTS (
    SELECT 1
    FROM finality_activation_fence_candidate.source_states AS source_state
    WHERE source_state.id = ANY(binding.source_state_ids)
      AND NOT source_state.active)
  THEN
    denial_reason := 'SOURCE_NOT_CURRENT';
  ELSIF EXISTS (
    SELECT 1
    FROM finality_activation_fence_candidate.source_states AS source_state
    WHERE source_state.id = ANY(binding.source_state_ids)
      AND source_state.manifest_valid_until <=
          now_value + interval '30 seconds')
  THEN
    denial_reason := 'MANIFEST_NOT_CURRENT';
  END IF;

  IF denial_reason IS NOT NULL THEN
    denial_classification := CASE effect.state
      WHEN 'PROCESSING' THEN 'IN_FLIGHT_UNCERTAIN'
      WHEN 'PUBLISHED' THEN 'PUBLISHED'
      WHEN 'ACKNOWLEDGED' THEN 'ACKNOWLEDGED'
      ELSE 'HELD'
    END;
    INSERT INTO finality_activation_fence_candidate.effect_admission_denials (
      effect_id, reason, observed_generation, prior_state,
      classification, denial_digest, denied_at
    ) VALUES (
      effect.id, denial_reason, fence.generation, effect.state,
      denial_classification,
      finality_activation_fence_candidate.digest_jsonb_v1(
        pg_catalog.jsonb_build_array(
          'W2CPAY_OUTBOUND_ADMISSION_DENIAL_V1', effect.id::text,
          normalized_action, denial_reason, effect.state,
          denial_classification, fence.generation::text,
          pg_catalog.encode(binding.binding_digest, 'hex'),
          pg_catalog.floor(extract(epoch FROM now_value) *
            1000000)::bigint::text)),
      now_value
    ) ON CONFLICT (effect_id, reason) DO NOTHING;
    GET DIAGNOSTICS denial_inserted = ROW_COUNT;

    IF effect.state IN ('PENDING', 'PROCESSING') THEN
      UPDATE finality_activation_fence_candidate.settlement_effects AS updated_effect
      SET state = 'HELD',
          updated_at = greatest(
            now_value, effect.updated_at + interval '1 microsecond')
      WHERE updated_effect.id = effect.id
      RETURNING * INTO effect;
    END IF;

    RETURN QUERY SELECT effect.id, effect.state::text, fence.generation,
      denial_inserted = 0, false;
    RETURN;
  END IF;

  SELECT * INTO existing_admission
  FROM finality_activation_fence_candidate.effect_admissions
  WHERE effect_id = effect.id AND action = normalized_action;
  IF FOUND THEN
    IF NOT (CASE normalized_action
      WHEN 'CLAIM' THEN effect.state IN (
        'PROCESSING', 'PUBLISHED', 'ACKNOWLEDGED')
      WHEN 'PUBLISH' THEN effect.state IN ('PUBLISHED', 'ACKNOWLEDGED')
      ELSE effect.state = 'ACKNOWLEDGED'
    END) THEN
      RAISE EXCEPTION USING ERRCODE = '23514',
        MESSAGE = 'outbound admission replay state is inconsistent';
    END IF;
    RETURN QUERY SELECT effect.id, effect.state::text,
      existing_admission.trust_generation, true, false;
    RETURN;
  END IF;

  IF (normalized_action = 'CLAIM' AND effect.state <> 'PENDING')
     OR (normalized_action = 'PUBLISH' AND effect.state <> 'PROCESSING')
     OR (normalized_action = 'ACK' AND effect.state <> 'PUBLISHED')
  THEN
    RAISE EXCEPTION USING ERRCODE = '23514',
      MESSAGE = 'invalid outbound effect state transition';
  END IF;

  INSERT INTO finality_activation_fence_candidate.effect_admissions (
    effect_id, action, trust_generation, admission_digest, admitted_at
  ) VALUES (
    effect.id, normalized_action, fence.generation,
    finality_activation_fence_candidate.digest_jsonb_v1(
      pg_catalog.jsonb_build_array(
        'W2CPAY_OUTBOUND_TRUST_ADMISSION_V1', effect.id::text,
        normalized_action, effect.state, target_state,
        fence.generation::text,
        pg_catalog.encode(binding.binding_digest, 'hex'),
        pg_catalog.floor(extract(epoch FROM now_value) *
          1000000)::bigint::text)),
    now_value
  );

  UPDATE finality_activation_fence_candidate.settlement_effects AS updated_effect
  SET state = target_state,
      claimed_by = CASE WHEN normalized_action = 'CLAIM'
                        THEN effect.id ELSE effect.claimed_by END,
      published_at = CASE WHEN normalized_action = 'PUBLISH'
                          THEN now_value ELSE effect.published_at END,
      acknowledged_at = CASE WHEN normalized_action = 'ACK'
                             THEN now_value ELSE effect.acknowledged_at END,
      updated_at = now_value
  WHERE updated_effect.id = effect.id
  RETURNING * INTO effect;

  RETURN QUERY SELECT effect.id, effect.state::text, fence.generation,
    false, true;
END
$function$;

CREATE FUNCTION finality_activation_fence_candidate.test_seed_history_v1(
  p_evidence_pair_count integer,
  p_activation_match_count integer,
  p_source_currently_valid boolean,
  p_escaped_effect boolean)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
AS $function$
DECLARE
  result_id uuid := infra.uuid_v7();
BEGIN
  IF p_evidence_pair_count IS NULL OR p_activation_match_count IS NULL
     OR p_evidence_pair_count < 0 OR p_activation_match_count < 0
     OR p_source_currently_valid IS NULL OR p_escaped_effect IS NULL
  THEN
    RAISE EXCEPTION USING ERRCODE = '22023';
  END IF;
  INSERT INTO finality_activation_fence_candidate.historical_facts (
    id, decision_id, evidence_pair_count, activation_match_count,
    source_currently_valid, escaped_effect, created_at
  ) VALUES (
    result_id, infra.uuid_v7(), p_evidence_pair_count,
    p_activation_match_count, p_source_currently_valid,
    p_escaped_effect, pg_catalog.clock_timestamp());
  RETURN result_id;
END
$function$;

CREATE FUNCTION finality_activation_fence_candidate.classify_history_v1(p_id uuid)
RETURNS text
LANGUAGE sql
STABLE
STRICT
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
AS $$
  SELECT CASE
    WHEN historical.escaped_effect THEN 'ESCAPED_EFFECT'
    WHEN NOT historical.source_currently_valid
         AND historical.activation_match_count > 0 THEN 'REVOKED_OR_STALE'
    WHEN historical.evidence_pair_count = 1
         AND historical.activation_match_count = 1 THEN 'PROVABLE'
    WHEN historical.evidence_pair_count > 1
         OR historical.activation_match_count > 1 THEN 'AMBIGUOUS'
    ELSE 'UNPROVABLE'
  END
  FROM finality_activation_fence_candidate.historical_facts AS historical
  WHERE historical.id = p_id
$$;

CREATE FUNCTION finality_activation_fence_candidate.mint_external_receipt_v1()
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '55000',
    MESSAGE = 'external signature verifier is absent; receipt minting disabled';
END
$$;

CREATE FUNCTION finality_activation_fence_candidate.activate_production_v1()
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '55000',
    MESSAGE = 'H1 remains open; candidate cannot activate production';
END
$$;

CREATE FUNCTION finality_activation_fence_candidate.backfill_history_v1()
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION USING ERRCODE = '55000',
    MESSAGE = 'historical finality provenance cannot be fabricated';
END
$$;

COMMIT;

BEGIN;

REVOKE ALL PRIVILEGES ON SCHEMA finality_activation_fence_candidate
  FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA
  finality_activation_fence_candidate FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA
  finality_activation_fence_candidate FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA
  finality_activation_fence_candidate FROM PUBLIC;

DO $runtime_acl$
DECLARE
  role_name name;
BEGIN
  FOR role_name IN
    SELECT role_row.rolname
    FROM pg_catalog.pg_roles AS role_row
    WHERE role_row.rolname LIKE 'w2cpay\_%' ESCAPE '\'
    ORDER BY role_row.rolname
  LOOP
    EXECUTE pg_catalog.format(
      'REVOKE ALL PRIVILEGES ON SCHEMA ' ||
      'finality_activation_fence_candidate FROM %I', role_name);
    EXECUTE pg_catalog.format(
      'REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA ' ||
      'finality_activation_fence_candidate FROM %I', role_name);
    EXECUTE pg_catalog.format(
      'REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA ' ||
      'finality_activation_fence_candidate FROM %I', role_name);
    EXECUTE pg_catalog.format(
      'REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA ' ||
      'finality_activation_fence_candidate FROM %I', role_name);
  END LOOP;
END
$runtime_acl$;

COMMIT;
