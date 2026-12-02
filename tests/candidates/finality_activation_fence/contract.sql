\set ON_ERROR_STOP on

CREATE TABLE finality_activation_fence_candidate.contract_assertions (
  assertion_name text PRIMARY KEY,
  passed boolean NOT NULL,
  detail text NOT NULL
);

CREATE FUNCTION finality_activation_fence_candidate.assert_contract_v1(
  p_name text,
  p_passed boolean,
  p_detail text
)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  INSERT INTO finality_activation_fence_candidate.contract_assertions
    (assertion_name, passed, detail)
  VALUES (p_name, coalesce(p_passed, false), p_detail);
  IF NOT coalesce(p_passed, false) THEN
    RAISE EXCEPTION 'contract assertion failed: %: %', p_name, p_detail;
  END IF;
END
$$;

REVOKE ALL ON FUNCTION
  finality_activation_fence_candidate.assert_contract_v1(text, boolean, text)
FROM PUBLIC;

CREATE FUNCTION finality_activation_fence_candidate.contract_uuid_v1(p_seed text)
RETURNS uuid
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path = pg_catalog, pg_temp
AS $$
  WITH value AS (SELECT pg_catalog.md5(p_seed) AS digest)
  SELECT (
    pg_catalog.substr(digest, 1, 8) || '-' ||
    pg_catalog.substr(digest, 9, 4) || '-4' ||
    pg_catalog.substr(digest, 14, 3) || '-8' ||
    pg_catalog.substr(digest, 18, 3) || '-' ||
    pg_catalog.substr(digest, 21, 12))::uuid
  FROM value
$$;

CREATE FUNCTION finality_activation_fence_candidate.contract_reset_v1()
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
AS $$
BEGIN
  PERFORM pg_catalog.set_config('session_replication_role', 'replica', true);
  TRUNCATE TABLE
    finality_activation_fence_candidate.effect_admission_denials,
    finality_activation_fence_candidate.effect_admissions,
    finality_activation_fence_candidate.effect_dispositions,
    finality_activation_fence_candidate.trust_invalidations,
    finality_activation_fence_candidate.settlement_effects,
    finality_activation_fence_candidate.decision_activation_bindings,
    finality_activation_fence_candidate.late_attestations,
    finality_activation_fence_candidate.decision_evidence,
    finality_activation_fence_candidate.finality_facts,
    finality_activation_fence_candidate.source_states,
    finality_activation_fence_candidate.external_receipts,
    finality_activation_fence_candidate.historical_facts;
  PERFORM pg_catalog.setval(
    'finality_activation_fence_candidate.effect_sequence'::regclass, 1, false);
  UPDATE finality_activation_fence_candidate.trust_fence
  SET generation = 1,
      updated_at = pg_catalog.clock_timestamp()
  WHERE singleton;
  PERFORM pg_catalog.set_config('session_replication_role', 'origin', true);
END
$$;

CREATE FUNCTION finality_activation_fence_candidate.contract_seed_fixture_v1(
  p_case text,
  p_required_groups integer DEFAULT 2,
  p_valid_for interval DEFAULT interval '10 minutes'
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
AS $$
DECLARE
  normalized_case text := pg_catalog.lower(pg_catalog.btrim(p_case));
  now_value timestamptz := pg_catalog.clock_timestamp();
  receipt_id uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':receipt');
  request_id uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':request');
  activation_id uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':activation');
  source_a uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':source:a');
  source_b uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':source:b');
  group_a uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':group:a');
  group_b uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':group:b');
  manifest_a uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':manifest:a');
  manifest_b uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':manifest:b');
  provider_a uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':provider:a');
  provider_b uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':provider:b');
  endpoint_a uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':endpoint:a');
  endpoint_b uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':endpoint:b');
  binding_a uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':binding:a');
  binding_b uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':binding:b');
  decision_id uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':decision');
  transaction_id uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':transaction');
  attestation_a uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':attestation:a');
  attestation_b uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':attestation:b');
  security_user uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':security:user');
  operations_user uuid := finality_activation_fence_candidate.contract_uuid_v1(p_case || ':operations:user');
  principal_a name := ('fin_' || pg_catalog.substr(pg_catalog.md5(p_case), 1, 12) || '_a')::name;
  principal_b name := ('fin_' || pg_catalog.substr(pg_catalog.md5(p_case), 1, 12) || '_b')::name;
  source_group_b uuid := group_b;
  source_manifest_b uuid := manifest_b;
  source_principal_b name := principal_b;
  source_binding_b uuid := binding_b;
  legal_a bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':legal:a');
  legal_b bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':legal:b');
  dns_a bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':dns:a');
  dns_b bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':dns:b');
  ip_a bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':ip:a');
  ip_b bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':ip:b');
  cloud_a bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':cloud:a');
  cloud_b bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':cloud:b');
  egress_a bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':egress:a');
  egress_b bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':egress:b');
  backend_a bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':backend:a');
  backend_b bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':backend:b');
  credential_a bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':credential:a');
  credential_b bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':credential:b');
  billing_a bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':billing:a');
  billing_b bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':billing:b');
  deployment_a bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':deployment:a');
  deployment_b bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':deployment:b');
  reviewer_key_a text := 'reviewer-' || pg_catalog.substr(pg_catalog.md5(p_case), 1, 12) || '-a';
  reviewer_key_b text := 'reviewer-' || pg_catalog.substr(pg_catalog.md5(p_case), 1, 12) || '-b';
  reviewer_root_a bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':reviewer-root:a');
  reviewer_root_b bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':reviewer-root:b');
  reviewer_signature_a bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':signature:a');
  reviewer_signature_b bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':signature:b');
  security_evidence bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':security:evidence');
  operations_evidence bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':operations:evidence');
  event_fingerprint bytea := finality_activation_fence_candidate.test_digest_v1(p_case || ':canonical-event');
  fact_decided_at_value timestamptz := now_value - interval '30 seconds';
  activation_valid_until_value timestamptz := now_value + p_valid_for;
  receipt_valid_until_value timestamptz := now_value + p_valid_for;
  source_active_a boolean := true;
  source_manifest_valid_a timestamptz := now_value + p_valid_for;
BEGIN
  IF normalized_case = '' OR p_required_groups NOT BETWEEN 2 AND 5
     OR p_valid_for <= interval '0 seconds'
  THEN
    RAISE EXCEPTION USING ERRCODE = '22023',
      MESSAGE = 'invalid contract fixture request';
  END IF;

  CASE normalized_case
    WHEN 'duplicate_group' THEN group_b := group_a;
    WHEN 'duplicate_manifest' THEN manifest_b := manifest_a;
    WHEN 'duplicate_principal' THEN principal_b := principal_a;
    WHEN 'duplicate_deployment' THEN deployment_b := deployment_a;
    WHEN 'same_approval_user' THEN operations_user := security_user;
    WHEN 'same_approval_evidence' THEN operations_evidence := security_evidence;
    WHEN 'same_legal_entity' THEN legal_b := legal_a;
    WHEN 'same_dns_origin' THEN dns_b := dns_a; ip_b := ip_a;
    WHEN 'same_cloud_tenant' THEN cloud_b := cloud_a;
    WHEN 'same_backend' THEN backend_b := backend_a;
    WHEN 'same_credential_admin' THEN credential_b := credential_a;
    WHEN 'same_billing_control' THEN billing_b := billing_a;
    WHEN 'same_reviewer' THEN
      reviewer_key_b := reviewer_key_a;
      reviewer_root_b := reviewer_root_a;
      reviewer_signature_b := reviewer_signature_a;
    WHEN 'missing_approval' THEN operations_user := NULL;
    WHEN 'pair_mismatch' THEN
      source_group_b := finality_activation_fence_candidate.contract_uuid_v1(
        p_case || ':mismatched-group:b');
    WHEN 'manifest_pair_mismatch' THEN
      source_manifest_b := finality_activation_fence_candidate.contract_uuid_v1(
        p_case || ':mismatched-manifest:b');
    WHEN 'principal_pair_mismatch' THEN
      source_principal_b := ('mismatch_' || pg_catalog.substr(pg_catalog.md5(p_case), 1, 12))::name;
    WHEN 'binding_pair_mismatch' THEN
      source_binding_b := finality_activation_fence_candidate.contract_uuid_v1(
        p_case || ':mismatched-binding:b');
    WHEN 'activation_expired_margin' THEN
      activation_valid_until_value := now_value + interval '30 seconds';
    WHEN 'activation_short_lived' THEN
      activation_valid_until_value := now_value + interval '35 seconds';
    WHEN 'receipt_expired_margin' THEN
      receipt_valid_until_value := now_value + interval '30 seconds';
    WHEN 'receipt_short_lived' THEN
      receipt_valid_until_value := now_value + interval '35 seconds';
    WHEN 'published_receipt_short_lived' THEN
      receipt_valid_until_value := now_value + interval '35 seconds';
    WHEN 'source_inactive' THEN
      source_active_a := false;
    WHEN 'future_decision' THEN
      fact_decided_at_value := now_value + interval '1 minute';
    WHEN 'manifest_expired' THEN
      source_manifest_valid_a := now_value + interval '30 seconds';
    WHEN 'manifest_short_lived' THEN
      source_manifest_valid_a := now_value + interval '35 seconds';
    ELSE NULL;
  END CASE;

  INSERT INTO finality_activation_fence_candidate.external_receipts (
    id, activation_request_id, activation_attestation_id,
    activation_request_fingerprint, activation_evidence_digest,
    required_independent_groups, source_a_id, source_b_id,
    group_a_id, group_b_id, group_a_config_version, group_b_config_version,
    manifest_a_id, manifest_b_id, manifest_a_version, manifest_b_version,
    provider_a_id, provider_b_id, endpoint_a_id, endpoint_b_id,
    principal_a, principal_b, binding_a_id, binding_b_id,
    legal_entity_a_sha256, legal_entity_b_sha256,
    dns_chain_a_sha256, dns_chain_b_sha256,
    resolved_ip_set_a_sha256, resolved_ip_set_b_sha256, asn_a, asn_b,
    cloud_account_a_sha256, cloud_account_b_sha256,
    egress_control_a_sha256, egress_control_b_sha256,
    backend_a_sha256, backend_b_sha256,
    credential_admin_a_sha256, credential_admin_b_sha256,
    billing_control_a_sha256, billing_control_b_sha256,
    deployment_control_a_sha256, deployment_control_b_sha256,
    reviewer_a_key_id, reviewer_b_key_id,
    reviewer_a_trust_root_sha256, reviewer_b_trust_root_sha256,
    reviewer_a_signature_sha256, reviewer_b_signature_sha256,
    security_approver_id, operations_approver_id,
    security_approval_evidence_sha256, operations_approval_evidence_sha256,
    canonical_bundle_sha256, external_verification_receipt_sha256,
    verifier_build_sha256, verification_policy_version,
    signature_verified, live_binding_verified,
    activation_valid_from, activation_valid_until, valid_from, valid_until,
    record_digest, created_at
  ) VALUES (
    receipt_id, request_id, activation_id,
    finality_activation_fence_candidate.test_digest_v1(p_case || ':request-fingerprint'),
    finality_activation_fence_candidate.test_digest_v1(p_case || ':activation-evidence'),
    p_required_groups, source_a, source_b, group_a, group_b, 1, 1,
    manifest_a, manifest_b, 1, 1, provider_a, provider_b,
    endpoint_a, endpoint_b, principal_a, principal_b, binding_a, binding_b,
    legal_a, legal_b, dns_a, dns_b, ip_a, ip_b, 64501, 64502,
    cloud_a, cloud_b, egress_a, egress_b, backend_a, backend_b,
    credential_a, credential_b, billing_a, billing_b,
    deployment_a, deployment_b, reviewer_key_a, reviewer_key_b,
    reviewer_root_a, reviewer_root_b, reviewer_signature_a,
    reviewer_signature_b, security_user, operations_user,
    security_evidence, operations_evidence,
    finality_activation_fence_candidate.test_digest_v1(p_case || ':bundle'),
    finality_activation_fence_candidate.test_digest_v1(p_case || ':verification-receipt'),
    finality_activation_fence_candidate.test_digest_v1(p_case || ':verifier-build'),
    1, true, true,
    now_value - interval '5 minutes', activation_valid_until_value,
    now_value - interval '5 minutes', receipt_valid_until_value,
    finality_activation_fence_candidate.test_digest_v1(p_case || ':record-placeholder'),
    now_value - interval '3 minutes'
  );

  INSERT INTO finality_activation_fence_candidate.source_states (
    id, external_receipt_id, source_slot, group_id, group_config_version,
    manifest_id, manifest_version, provider_id, endpoint_id, principal_name,
    binding_id, deployment_control_sha256, credential_admin_sha256, active,
    manifest_valid_until, created_at
  ) VALUES
    (source_a, receipt_id, 'A', group_a, 1, manifest_a, 1, provider_a,
     endpoint_a, principal_a, binding_a, deployment_a, credential_a,
     source_active_a,
     source_manifest_valid_a, now_value - interval '2 minutes'),
    (source_b, receipt_id, 'B', source_group_b, 1, source_manifest_b, 1,
     provider_b, endpoint_b, source_principal_b, source_binding_b,
     deployment_b, credential_b, true, now_value + p_valid_for,
     now_value - interval '2 minutes');

  INSERT INTO finality_activation_fence_candidate.finality_facts (
    decision_id, blockchain_transaction_id, status, policy_version,
    required_independent_groups, event_fingerprint_sha256, decided_at,
    contradictory, created_at
  ) VALUES (
    decision_id, transaction_id, 'SATISFIED', 1, p_required_groups,
    event_fingerprint, fact_decided_at_value,
    normalized_case = 'fact_contradictory', now_value - interval '1 minute');

  INSERT INTO finality_activation_fence_candidate.decision_evidence (
    decision_id, source_state_id, provider_group_id, provider_manifest_id,
    endpoint_id, principal_name, binding_id, attestation_id,
    event_fingerprint_sha256, receipt_success, valid_until, created_at
  ) VALUES (
    decision_id, source_a, group_a, manifest_a, endpoint_a, principal_a,
    binding_a, attestation_a, event_fingerprint, true,
    now_value + p_valid_for, now_value - interval '45 seconds');

  IF normalized_case <> 'one_group' THEN
    INSERT INTO finality_activation_fence_candidate.decision_evidence (
      decision_id, source_state_id, provider_group_id, provider_manifest_id,
      endpoint_id, principal_name, binding_id, attestation_id,
      event_fingerprint_sha256, receipt_success, valid_until, created_at
    ) VALUES (
      decision_id, source_b, source_group_b, source_manifest_b, endpoint_b,
      source_principal_b, source_binding_b, attestation_b,
      CASE WHEN normalized_case = 'event_mismatch'
           THEN finality_activation_fence_candidate.test_digest_v1(p_case || ':wrong-event')
           ELSE event_fingerprint END,
      normalized_case <> 'failed_receipt', now_value + p_valid_for,
      now_value - interval '45 seconds');
  END IF;

  IF normalized_case = 'late_contradictory' THEN
    PERFORM *
    FROM finality_activation_fence_candidate.record_late_contradiction_v1(
      decision_id, source_a,
      finality_activation_fence_candidate.test_digest_v1(p_case || ':late-conflict'),
      finality_activation_fence_candidate.contract_uuid_v1(p_case || ':late-op'));
  END IF;

  RETURN pg_catalog.jsonb_build_object(
    'receipt_id', receipt_id,
    'activation_id', activation_id,
    'source_a_id', source_a,
    'source_b_id', source_b,
    'manifest_a_id', manifest_a,
    'principal_a', principal_a::text,
    'binding_a_id', binding_a,
    'decision_id', decision_id,
    'transaction_id', transaction_id,
    'attestation_a_id', attestation_a,
    'attestation_b_id', attestation_b);
END
$$;

CREATE FUNCTION finality_activation_fence_candidate.contract_clone_decision_v1(
  p_source_decision uuid,
  p_seed text
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
AS $$
DECLARE
  result_decision uuid :=
    finality_activation_fence_candidate.contract_uuid_v1(p_seed || ':decision');
BEGIN
  INSERT INTO finality_activation_fence_candidate.finality_facts (
    decision_id, blockchain_transaction_id, status, policy_version,
    required_independent_groups, event_fingerprint_sha256, decided_at,
    contradictory, created_at
  )
  SELECT result_decision,
         finality_activation_fence_candidate.contract_uuid_v1(p_seed || ':transaction'),
         status, policy_version, required_independent_groups,
         event_fingerprint_sha256, decided_at, contradictory, created_at
  FROM finality_activation_fence_candidate.finality_facts
  WHERE decision_id = p_source_decision;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'P0002',
      MESSAGE = 'source decision for contract clone is absent';
  END IF;

  INSERT INTO finality_activation_fence_candidate.decision_evidence (
    decision_id, source_state_id, provider_group_id, provider_manifest_id,
    endpoint_id, principal_name, binding_id, attestation_id,
    event_fingerprint_sha256, receipt_success, valid_until, created_at
  )
  SELECT result_decision, evidence.source_state_id,
         evidence.provider_group_id, evidence.provider_manifest_id,
         evidence.endpoint_id, evidence.principal_name, evidence.binding_id,
         finality_activation_fence_candidate.contract_uuid_v1(
           p_seed || ':attestation:' || evidence.source_state_id::text),
         evidence.event_fingerprint_sha256, evidence.receipt_success,
         evidence.valid_until, evidence.created_at
  FROM finality_activation_fence_candidate.decision_evidence evidence
  WHERE evidence.decision_id = p_source_decision
  ORDER BY evidence.provider_group_id, evidence.source_state_id;
  RETURN result_decision;
END
$$;

REVOKE ALL ON FUNCTION
  finality_activation_fence_candidate.contract_uuid_v1(text),
  finality_activation_fence_candidate.contract_reset_v1(),
  finality_activation_fence_candidate.contract_seed_fixture_v1(text, integer, interval),
  finality_activation_fence_candidate.contract_clone_decision_v1(uuid, text)
FROM PUBLIC;

CREATE FUNCTION finality_activation_fence_candidate.contract_expect_seed_failure_v1(
  p_case text,
  p_expected_state text
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
AS $$
BEGIN
  PERFORM finality_activation_fence_candidate.contract_reset_v1();
  BEGIN
    PERFORM finality_activation_fence_candidate.contract_seed_fixture_v1(
      p_case, 2, interval '10 minutes');
    RAISE EXCEPTION 'negative fixture unexpectedly succeeded: %', p_case;
  EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE <> p_expected_state THEN
      RAISE;
    END IF;
  END;
  IF EXISTS (SELECT 1 FROM finality_activation_fence_candidate.external_receipts)
     OR EXISTS (SELECT 1 FROM finality_activation_fence_candidate.source_states)
     OR EXISTS (SELECT 1 FROM finality_activation_fence_candidate.finality_facts)
     OR EXISTS (SELECT 1 FROM finality_activation_fence_candidate.settlement_effects)
  THEN
    RAISE EXCEPTION 'negative fixture left unintended rows: %', p_case;
  END IF;
  RETURN true;
END
$$;

CREATE FUNCTION finality_activation_fence_candidate.contract_expect_settle_failure_v1(
  p_case text,
  p_required_groups integer,
  p_valid_for interval,
  p_expected_state text
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
AS $$
DECLARE
  fixture jsonb;
  decision_id uuid;
BEGIN
  PERFORM finality_activation_fence_candidate.contract_reset_v1();
  fixture := finality_activation_fence_candidate.contract_seed_fixture_v1(
    p_case, p_required_groups, p_valid_for);
  decision_id := (fixture ->> 'decision_id')::uuid;
  BEGIN
    PERFORM * FROM finality_activation_fence_candidate.settle_v1(
      decision_id,
      finality_activation_fence_candidate.contract_uuid_v1(p_case || ':settle-op'));
    RAISE EXCEPTION 'negative settlement unexpectedly succeeded: %', p_case;
  EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE <> p_expected_state THEN
      RAISE;
    END IF;
  END;
  IF EXISTS (SELECT 1 FROM finality_activation_fence_candidate.settlement_effects)
     OR EXISTS (SELECT 1 FROM finality_activation_fence_candidate.decision_activation_bindings)
  THEN
    RAISE EXCEPTION 'negative settlement left an effect or binding: %', p_case;
  END IF;
  RETURN true;
END
$$;

CREATE FUNCTION finality_activation_fence_candidate.contract_expect_invalidated_failure_v1(
  p_case text,
  p_cause_kind text,
  p_expected_state text DEFAULT '23514'
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, finality_activation_fence_candidate, pg_temp
AS $$
DECLARE
  fixture jsonb;
  decision_id uuid;
  cause_id uuid;
BEGIN
  PERFORM finality_activation_fence_candidate.contract_reset_v1();
  fixture := finality_activation_fence_candidate.contract_seed_fixture_v1(
    p_case, 2, interval '10 minutes');
  decision_id := (fixture ->> 'decision_id')::uuid;
  cause_id := CASE
    WHEN pg_catalog.upper(p_cause_kind) IN ('ACTIVATION', 'EXTERNAL_RECEIPT')
      THEN (fixture ->> 'receipt_id')::uuid
    ELSE (fixture ->> 'source_a_id')::uuid
  END;
  PERFORM * FROM finality_activation_fence_candidate.invalidate_v1(
    p_cause_kind, cause_id,
    finality_activation_fence_candidate.contract_uuid_v1(p_case || ':invalidate-op'));
  BEGIN
    PERFORM * FROM finality_activation_fence_candidate.settle_v1(
      decision_id,
      finality_activation_fence_candidate.contract_uuid_v1(p_case || ':settle-op'));
    RAISE EXCEPTION 'invalidated settlement unexpectedly succeeded: %', p_case;
  EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE <> p_expected_state THEN
      RAISE;
    END IF;
  END;
  IF EXISTS (SELECT 1 FROM finality_activation_fence_candidate.settlement_effects)
     OR EXISTS (SELECT 1 FROM finality_activation_fence_candidate.decision_activation_bindings)
     OR (SELECT generation <> 2
         FROM finality_activation_fence_candidate.trust_fence WHERE singleton)
     OR (SELECT count(*) <> 1
         FROM finality_activation_fence_candidate.trust_invalidations)
  THEN
    RAISE EXCEPTION 'invalidated settlement violated zero-effect/generation contract: %', p_case;
  END IF;
  RETURN true;
END
$$;

REVOKE ALL ON FUNCTION
  finality_activation_fence_candidate.contract_expect_seed_failure_v1(text, text),
  finality_activation_fence_candidate.contract_expect_settle_failure_v1(text, integer, interval, text),
  finality_activation_fence_candidate.contract_expect_invalidated_failure_v1(text, text, text)
FROM PUBLIC;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA
  finality_activation_fence_candidate FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA
  finality_activation_fence_candidate FROM PUBLIC;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA
  finality_activation_fence_candidate FROM PUBLIC;

DO $contract_runtime_acl$
DECLARE
  role_name name;
BEGIN
  FOR role_name IN
    SELECT role_row.rolname
    FROM pg_catalog.pg_roles role_row
    WHERE role_row.rolname LIKE 'w2cpay\_%' ESCAPE '\'
    ORDER BY role_row.rolname
  LOOP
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
$contract_runtime_acl$;

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'exact_clean_schema54',
  (SELECT count(*) = 1 AND min(version) = 54 AND NOT bool_or(dirty)
     FROM public.schema_migrations),
  'candidate requires one exact clean Schema54 baseline row');

WITH expected(relname, relkind) AS (VALUES
  ('trust_fence', 'r'::"char"),
  ('effect_sequence', 'S'::"char"),
  ('external_receipts', 'r'::"char"),
  ('source_states', 'r'::"char"),
  ('finality_facts', 'r'::"char"),
  ('decision_evidence', 'r'::"char"),
  ('late_attestations', 'r'::"char"),
  ('decision_activation_bindings', 'r'::"char"),
  ('settlement_effects', 'r'::"char"),
  ('trust_invalidations', 'r'::"char"),
  ('effect_dispositions', 'r'::"char"),
  ('effect_admissions', 'r'::"char"),
  ('effect_admission_denials', 'r'::"char"),
  ('historical_facts', 'r'::"char")
), missing AS (
  SELECT * FROM expected
  EXCEPT
  SELECT c.relname, c.relkind
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'finality_activation_fence_candidate'
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'required_candidate_relations',
  NOT EXISTS (SELECT 1 FROM missing),
  'all trust, binding, effect, invalidation, and history relations exist');

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'candidate_schema_public_denied',
  NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_namespace n
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a
    WHERE n.nspname = 'finality_activation_fence_candidate'
      AND a.grantee = 0
      AND a.privilege_type = 'USAGE'),
  'PUBLIC has no candidate schema usage');

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'candidate_functions_public_denied',
  NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
    WHERE n.nspname = 'finality_activation_fence_candidate'
      AND a.grantee = 0
      AND a.privilege_type = 'EXECUTE'),
  'PUBLIC executes no candidate function');

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'production_roles_have_no_candidate_capability',
  NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles r
    WHERE r.rolname LIKE 'w2cpay\_%' ESCAPE '\'
      AND (
        pg_catalog.has_schema_privilege(
          r.oid, 'finality_activation_fence_candidate', 'USAGE')
        OR EXISTS (
          SELECT 1
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
          WHERE n.nspname = 'finality_activation_fence_candidate'
            AND pg_catalog.has_function_privilege(r.oid, p.oid, 'EXECUTE'))
        OR EXISTS (
          SELECT 1
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'finality_activation_fence_candidate'
            AND c.relkind IN ('r', 'p')
            AND pg_catalog.has_table_privilege(
              r.oid, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')))),
  'all production runtime and provisioner roles are outside the candidate schema');

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'no_cascading_candidate_foreign_keys',
  NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint c
    JOIN pg_catalog.pg_class r ON r.oid = c.conrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = r.relnamespace
    WHERE n.nspname = 'finality_activation_fence_candidate'
      AND c.contype = 'f'
      AND (c.confdeltype = 'c' OR c.confupdtype = 'c')),
  'candidate facts cannot be removed or rewritten through cascading keys');

WITH required(table_name, column_name) AS (VALUES
  ('external_receipts', 'activation_valid_from'),
  ('external_receipts', 'activation_valid_until'),
  ('external_receipts', 'valid_from'),
  ('external_receipts', 'valid_until'),
  ('source_states', 'active'),
  ('source_states', 'manifest_valid_until'),
  ('decision_activation_bindings', 'decision_id'),
  ('decision_activation_bindings', 'blockchain_transaction_id'),
  ('decision_activation_bindings', 'activation_request_id'),
  ('decision_activation_bindings', 'activation_attestation_id'),
  ('decision_activation_bindings', 'activation_request_fingerprint'),
  ('decision_activation_bindings', 'activation_evidence_digest'),
  ('decision_activation_bindings', 'activation_valid_from'),
  ('decision_activation_bindings', 'activation_valid_until'),
  ('decision_activation_bindings', 'policy_version'),
  ('decision_activation_bindings', 'required_independent_groups'),
  ('decision_activation_bindings', 'source_state_ids'),
  ('decision_activation_bindings', 'provider_group_ids'),
  ('decision_activation_bindings', 'provider_group_config_versions'),
  ('decision_activation_bindings', 'provider_manifest_ids'),
  ('decision_activation_bindings', 'provider_manifest_versions'),
  ('decision_activation_bindings', 'endpoint_ids'),
  ('decision_activation_bindings', 'principal_names'),
  ('decision_activation_bindings', 'deployment_control_sha256'),
  ('decision_activation_bindings', 'binding_ids'),
  ('decision_activation_bindings', 'attestation_ids'),
  ('decision_activation_bindings', 'event_fingerprint_sha256'),
  ('decision_activation_bindings', 'external_receipt_id'),
  ('decision_activation_bindings', 'canonical_bundle_sha256'),
  ('decision_activation_bindings', 'external_verification_receipt_sha256'),
  ('decision_activation_bindings', 'external_receipt_record_digest'),
  ('decision_activation_bindings', 'verifier_build_sha256'),
  ('decision_activation_bindings', 'verification_policy_version'),
  ('decision_activation_bindings', 'reviewer_key_ids'),
  ('decision_activation_bindings', 'reviewer_trust_root_sha256'),
  ('decision_activation_bindings', 'reviewer_signature_sha256'),
  ('decision_activation_bindings', 'security_approver_id'),
  ('decision_activation_bindings', 'operations_approver_id'),
  ('decision_activation_bindings', 'security_approval_evidence_sha256'),
  ('decision_activation_bindings', 'operations_approval_evidence_sha256'),
  ('decision_activation_bindings', 'fact_snapshot_digest'),
  ('decision_activation_bindings', 'source_snapshot_digest'),
  ('decision_activation_bindings', 'evidence_snapshot_digest'),
  ('decision_activation_bindings', 'external_receipt_valid_from'),
  ('decision_activation_bindings', 'external_receipt_valid_until'),
  ('decision_activation_bindings', 'trust_generation'),
  ('decision_activation_bindings', 'validated_at'),
  ('decision_activation_bindings', 'binding_digest'),
  ('decision_activation_bindings', 'created_at'),
  ('trust_invalidations', 'cause_kind'),
  ('trust_invalidations', 'cause_id'),
  ('trust_invalidations', 'generation_before'),
  ('trust_invalidations', 'generation_after'),
  ('trust_invalidations', 'effect_upper_sequence'),
  ('trust_invalidations', 'examined_count'),
  ('trust_invalidations', 'held_count'),
  ('trust_invalidations', 'in_flight_uncertain_count'),
  ('trust_invalidations', 'published_count'),
  ('trust_invalidations', 'acknowledged_count'),
  ('trust_invalidations', 'effect_set_digest'),
  ('trust_invalidations', 'receipt_digest'),
  ('trust_invalidations', 'created_at')
), missing AS (
  SELECT * FROM required
  EXCEPT
  SELECT c.relname, a.attname
  FROM pg_catalog.pg_attribute a
  JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'finality_activation_fence_candidate'
    AND a.attnum > 0
    AND NOT a.attisdropped
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'complete_binding_and_invalidation_abi',
  NOT EXISTS (SELECT 1 FROM missing),
  'the append-only binding and unified invalidation receipt contain every frozen-contract field');

WITH immutable_relations(relname, guard_function) AS (VALUES
  ('external_receipts', 'reject_immutable_mutation_v1'),
  ('source_states', 'reject_immutable_mutation_v1'),
  ('finality_facts', 'reject_immutable_mutation_v1'),
  ('decision_evidence', 'reject_immutable_mutation_v1'),
  ('late_attestations', 'reject_immutable_mutation_v1'),
  ('decision_activation_bindings', 'reject_immutable_mutation_v1'),
  ('effect_dispositions', 'reject_immutable_mutation_v1'),
  ('effect_admissions', 'reject_immutable_mutation_v1'),
  ('effect_admission_denials', 'reject_immutable_mutation_v1'),
  ('historical_facts', 'reject_immutable_mutation_v1'),
  ('trust_invalidations', 'reject_immutable_mutation_v1')
), expected(relname, tgtype, guard_function) AS (
  SELECT relname, 27::smallint, guard_function FROM immutable_relations
  UNION ALL
  SELECT relname, 34::smallint, guard_function FROM immutable_relations
), actual(relname, tgtype, guard_function) AS (
  SELECT c.relname, t.tgtype, p.proname
  FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
  WHERE n.nspname = 'finality_activation_fence_candidate'
    AND NOT t.tgisinternal
    AND EXISTS (SELECT 1 FROM immutable_relations i WHERE i.relname = c.relname)
    AND t.tgtype IN (27, 34)
    AND t.tgenabled = 'O'
), difference AS (
  (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual)
  UNION ALL
  (SELECT * FROM actual EXCEPT ALL SELECT * FROM expected)
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'exact_append_only_row_and_truncate_guards',
  (SELECT count(*) = 22 FROM expected)
  AND NOT EXISTS (SELECT 1 FROM difference),
  'every immutable provenance table has one enabled row guard and one enabled truncate guard');

WITH expected(relname, tgtype, guard_function) AS (VALUES
  ('settlement_effects', 27::smallint, 'guard_settlement_effect_v1'),
  ('settlement_effects', 34::smallint, 'guard_settlement_effect_v1'),
  ('trust_fence', 27::smallint, 'guard_trust_fence_v1'),
  ('trust_fence', 34::smallint, 'guard_trust_fence_v1')
), actual(relname, tgtype, guard_function) AS (
  SELECT c.relname, t.tgtype, p.proname
  FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
  WHERE n.nspname = 'finality_activation_fence_candidate'
    AND c.relname IN ('settlement_effects', 'trust_fence')
    AND NOT t.tgisinternal
    AND t.tgenabled = 'O'
), difference AS (
  (SELECT * FROM expected EXCEPT ALL SELECT * FROM actual)
  UNION ALL
  (SELECT * FROM actual EXCEPT ALL SELECT * FROM expected)
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'effect_and_fence_transition_guards',
  NOT EXISTS (SELECT 1 FROM difference),
  'effect identity and trust generation cannot be deleted, truncated, or arbitrarily rewritten');

WITH trigger_shape AS (
  SELECT count(*) = 1 AS exact_trigger
  FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'finality_activation_fence_candidate'
    AND c.relname = 'trust_invalidations'
    AND NOT t.tgisinternal
    AND t.tgtype = 7
    AND t.tgenabled = 'O'
    AND t.tgfoid =
      'finality_activation_fence_candidate.prepare_trust_invalidation_v1()'::regprocedure
), function_shape AS (
  SELECT p.prosecdef,
         pg_catalog.pg_get_functiondef(p.oid) AS definition
  FROM pg_catalog.pg_proc p
  WHERE p.oid =
    'finality_activation_fence_candidate.prepare_trust_invalidation_v1()'::regprocedure
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'unified_invalidation_direct_dml_fence',
  (SELECT exact_trigger FROM trigger_shape)
  AND (SELECT prosecdef
       AND pg_catalog.strpos(definition, 'trust_fence') > 0
       AND pg_catalog.strpos(definition, 'FOR UPDATE') > 0
       AND pg_catalog.strpos(definition, 'effect_upper_sequence') > 0
       AND pg_catalog.strpos(definition, 'effect_set_digest') > 0
       AND pg_catalog.strpos(definition, 'generation + 1') > 0
       AND pg_catalog.strpos(definition, 'settlement_effects') > 0
       AND pg_catalog.strpos(definition, 'effect_dispositions') > 0
       FROM function_shape),
  'every receipt insert first owns the exclusive singleton and atomically derives containment');

WITH definition AS (
  SELECT pg_catalog.pg_get_functiondef(
    'finality_activation_fence_candidate.guard_trust_fence_v1()'::regprocedure) AS value
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'trust_generation_has_no_direct_owner_bypass',
  (SELECT pg_catalog.strpos(value, 'pg_trigger_depth()') > 0
          AND pg_catalog.strpos(value, '<> 2') > 0
     FROM definition),
  'the singleton generation advances only from the unified invalidation trigger');

WITH required(sig) AS (VALUES
  ('finality_activation_fence_candidate.contract_reset_v1()'),
  ('finality_activation_fence_candidate.contract_seed_fixture_v1(text,integer,interval)'),
  ('finality_activation_fence_candidate.settle_v1(uuid,uuid)'),
  ('finality_activation_fence_candidate.invalidate_v1(text,uuid,uuid)'),
  ('finality_activation_fence_candidate.outbound_admit_v1(uuid,text)'),
  ('finality_activation_fence_candidate.record_late_contradiction_v1(uuid,uuid,bytea,uuid)'),
  ('finality_activation_fence_candidate.test_seed_history_v1(integer,integer,boolean,boolean)'),
  ('finality_activation_fence_candidate.classify_history_v1(uuid)'),
  ('finality_activation_fence_candidate.mint_external_receipt_v1()'),
  ('finality_activation_fence_candidate.activate_production_v1()'),
  ('finality_activation_fence_candidate.backfill_history_v1()')
), missing AS (
  SELECT sig FROM required
  WHERE pg_catalog.to_regprocedure(sig) IS NULL
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'required_candidate_entry_points',
  NOT EXISTS (SELECT 1 FROM missing),
  'candidate exposes only the isolated settlement/invalidation model and disabled production entries');

WITH required(sig) AS (VALUES
  ('finality_activation_fence_candidate.settle_v1(uuid,uuid)'),
  ('finality_activation_fence_candidate.invalidate_v1(text,uuid,uuid)'),
  ('finality_activation_fence_candidate.outbound_admit_v1(uuid,text)'),
  ('finality_activation_fence_candidate.record_late_contradiction_v1(uuid,uuid,bytea,uuid)')
), properties AS (
  SELECT r.sig, p.prosecdef, p.provolatile, p.proparallel, p.proconfig
  FROM required r
  JOIN pg_catalog.pg_proc p ON p.oid = r.sig::regprocedure
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'bounded_hardened_writer_entry_points',
  (SELECT count(*) = 4
          AND bool_and(prosecdef)
          AND bool_and(provolatile = 'v')
          AND bool_and(proparallel = 'u')
          AND bool_and('statement_timeout=10s' = ANY(proconfig))
          AND bool_and(EXISTS (
            SELECT 1 FROM unnest(proconfig) option_value
            WHERE option_value LIKE 'search_path=pg_catalog,%'))
     FROM properties),
  'settlement, invalidation, and outbound admissions are bounded hardened writers');

WITH required(sig) AS (VALUES
  ('finality_activation_fence_candidate.settle_v1(uuid,uuid)'),
  ('finality_activation_fence_candidate.invalidate_v1(text,uuid,uuid)'),
  ('finality_activation_fence_candidate.record_late_contradiction_v1(uuid,uuid,bytea,uuid)'),
  ('finality_activation_fence_candidate.outbound_admit_v1(uuid,text)'),
  ('finality_activation_fence_candidate.prepare_trust_invalidation_v1()')
), definitions AS (
  SELECT r.sig, pg_catalog.pg_get_functiondef(r.sig::regprocedure) AS value
  FROM required r
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'read_committed_visibility_fence_static',
  (SELECT count(*) = 5
          AND bool_and(value LIKE '%current_setting(''transaction_isolation'')%')
          AND bool_and(value LIKE '%<> ''read committed''%')
          AND bool_and(value LIKE '%ERRCODE = ''55000''%')
     FROM definitions),
  'every sanctioned writer and the direct invalidation trigger reject stale transaction snapshots');

WITH definition AS (
  SELECT pg_catalog.pg_get_functiondef(
    'finality_activation_fence_candidate.settle_v1(uuid,uuid)'::regprocedure) AS value
), positions AS (
  SELECT pg_catalog.strpos(value, 'SELECT * INTO STRICT fence') AS fence_lock,
         pg_catalog.strpos(
           value, 'IF NOT pg_catalog.pg_try_advisory_xact_lock') AS key_lock,
         pg_catalog.strpos(value, 'SELECT * INTO existing_effect') AS readback,
         value
  FROM definition
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'settlement_fence_and_idempotency_lock_precede_readback',
  (SELECT fence_lock > 0 AND key_lock > fence_lock AND readback > key_lock
          AND value LIKE '%W2CPAY_FINALITY_SETTLEMENT_IDEMPOTENCY_V1:%'
          AND value LIKE '%hashtextextended%'
          AND value LIKE '%ERRCODE = ''40001''%'
     FROM positions),
  'settlement replay must cross the shared fence and take-or-retry the HMAC-domain idempotency key before readback');

WITH definitions AS (
  SELECT
    pg_catalog.pg_get_functiondef(
      'finality_activation_fence_candidate.settle_v1(uuid,uuid)'::regprocedure) AS settlement,
    pg_catalog.pg_get_functiondef(
      'finality_activation_fence_candidate.outbound_admit_v1(uuid,text)'::regprocedure) AS outbound
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'shared_fence_and_expiry_protocol_static',
  (SELECT
      pg_catalog.strpos(settlement, 'trust_fence') > 0
      AND pg_catalog.strpos(settlement, 'FOR SHARE') > 0
      AND pg_catalog.strpos(settlement, 'trust_fence') <
          pg_catalog.strpos(settlement, 'finality_facts')
      AND pg_catalog.strpos(settlement, 'finality_facts') <
          pg_catalog.strpos(settlement, 'decision_evidence')
      AND pg_catalog.strpos(settlement, 'clock_timestamp()') >
          pg_catalog.strpos(settlement, 'external_receipts')
      AND settlement LIKE '%required_independent_groups <> 2%'
      AND settlement LIKE '%interval ''30 seconds''%'
      AND settlement LIKE '%activation_valid_until%'
      AND settlement LIKE '%fact.decided_at > now_value%'
      AND settlement LIKE '%source_state.active%'
      AND settlement LIKE '%manifest_valid_until%'
      AND settlement LIKE '%trust_invalidations%'
      AND settlement LIKE '%late_attestations%'
      AND pg_catalog.strpos(outbound, 'trust_fence') > 0
      AND pg_catalog.strpos(outbound, 'FOR SHARE') > 0
      AND pg_catalog.strpos(outbound, 'trust_fence') <
          pg_catalog.strpos(outbound, 'settlement_effects')
      AND pg_catalog.strpos(outbound, 'clock_timestamp()') >
          pg_catalog.strpos(outbound, 'external_receipts')
      AND outbound LIKE '%interval ''30 seconds''%'
      AND outbound LIKE '%ACTIVATION_NOT_CURRENT%'
      AND outbound LIKE '%RECEIPT_NOT_CURRENT%'
      AND outbound LIKE '%SOURCE_NOT_CURRENT%'
      AND outbound LIKE '%MANIFEST_NOT_CURRENT%'
      AND outbound LIKE '%effect.binding_digest IS DISTINCT FROM binding.binding_digest%'
      AND outbound LIKE '%effect.trust_generation <> binding.trust_generation%'
      AND outbound LIKE '%trust_invalidations%'
      AND outbound LIKE '%effect_dispositions%'
    FROM definitions),
  'money and outbound paths lock the singleton first and validate DB-clock margin after trust locks');

WITH definitions AS (
  SELECT
    pg_catalog.pg_get_functiondef(
      'finality_activation_fence_candidate.invalidate_v1(text,uuid,uuid)'::regprocedure) AS invalidation,
    pg_catalog.pg_get_functiondef(
      'finality_activation_fence_candidate.outbound_admit_v1(uuid,text)'::regprocedure) AS outbound,
    pg_catalog.pg_get_functiondef(
      'finality_activation_fence_candidate.record_late_contradiction_v1(uuid,uuid,bytea,uuid)'::regprocedure) AS late,
    pg_catalog.pg_get_functiondef(
      'finality_activation_fence_candidate.test_seed_history_v1(integer,integer,boolean,boolean)'::regprocedure) AS history
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'nullable_writer_arguments_fail_closed_static',
  (SELECT invalidation LIKE '%p_cause_kind IS NULL%'
          AND invalidation LIKE '%p_cause_id IS NULL%'
          AND invalidation LIKE '%p_idempotency_key IS NULL%'
          AND outbound LIKE '%p_effect_id IS NULL%'
          AND outbound LIKE '%p_action IS NULL%'
          AND late LIKE '%p_event_fingerprint_sha256 IS NULL%'
          AND history LIKE '%p_evidence_pair_count IS NULL%'
          AND history LIKE '%p_activation_match_count IS NULL%'
          AND history LIKE '%p_source_currently_valid IS NULL%'
          AND history LIKE '%p_escaped_effect IS NULL%'
     FROM definitions),
  'nullable invalidation, outbound, late-evidence, and history inputs are rejected before mutation');

WITH definition AS (
  SELECT pg_catalog.pg_get_functiondef(
    'finality_activation_fence_candidate.settle_v1(uuid,uuid)'::regprocedure) AS value
), digest_section AS (
  SELECT pg_catalog.split_part(
    pg_catalog.split_part(value, 'derived_binding_digest :=', 2),
    'INSERT INTO finality_activation_fence_candidate.decision_activation_bindings', 1) AS value
  FROM definition
)
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'binding_digest_covers_complete_derived_provenance',
  (SELECT value LIKE '%activation_request_fingerprint%'
          AND value LIKE '%activation_evidence_digest%'
          AND value LIKE '%receipt.activation_valid_from%'
          AND value LIKE '%receipt.activation_valid_until%'
          AND value LIKE '%receipt.valid_from%'
          AND value LIKE '%receipt.valid_until%'
          AND value LIKE '%group_versions%'
          AND value LIKE '%manifest_versions%'
          AND value LIKE '%endpoint_ids_value%'
          AND value LIKE '%deployment_digests%'
          AND value LIKE '%attestation_ids_value%'
          AND value LIKE '%event_fingerprint_sha256%'
          AND value LIKE '%canonical_bundle_sha256%'
          AND value LIKE '%external_verification_receipt_sha256%'
          AND value LIKE '%record_digest%'
          AND value LIKE '%verifier_build_sha256%'
          AND value LIKE '%verification_policy_version%'
          AND value LIKE '%reviewer_a_key_id%'
          AND value LIKE '%reviewer_b_key_id%'
          AND value LIKE '%reviewer_a_trust_root_sha256%'
          AND value LIKE '%reviewer_b_trust_root_sha256%'
          AND value LIKE '%reviewer_a_signature_sha256%'
          AND value LIKE '%reviewer_b_signature_sha256%'
          AND value LIKE '%security_approver_id%'
          AND value LIKE '%operations_approver_id%'
          AND value LIKE '%security_approval_evidence_sha256%'
          AND value LIKE '%operations_approval_evidence_sha256%'
          AND value LIKE '%fact_snapshot_digest_value%'
          AND value LIKE '%source_snapshot_digest_value%'
          AND value LIKE '%evidence_snapshot_digest_value%'
          AND value LIKE '%fence.generation%'
          AND value LIKE '%now_value%'
     FROM digest_section),
  'domain-separated binding digest includes activation, selected sources, reviewers, approvals, validity, and fence time');

CREATE OR REPLACE FUNCTION pg_temp.expect_state(p_sql text, p_state text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  BEGIN
    EXECUTE p_sql;
    RAISE EXCEPTION 'statement unexpectedly succeeded: %', p_sql;
  EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE <> p_state THEN
      RAISE;
    END IF;
  END;
END
$$;

SELECT pg_temp.expect_state(
  'SELECT finality_activation_fence_candidate.mint_external_receipt_v1()',
  '55000');
SELECT pg_temp.expect_state(
  'SELECT finality_activation_fence_candidate.activate_production_v1()',
  '55000');
SELECT pg_temp.expect_state(
  'SELECT finality_activation_fence_candidate.backfill_history_v1()',
  '55000');

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'production_and_receipt_minting_hard_disabled',
  NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.external_receipts)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.decision_activation_bindings)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.settlement_effects)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.trust_invalidations),
  'disabled mint, production activation, and history backfill return 55000 with zero mutation');

SELECT finality_activation_fence_candidate.contract_reset_v1();
SELECT fixture ->> 'decision_id' AS decision_id,
       fixture ->> 'source_a_id' AS source_a_id
FROM (SELECT finality_activation_fence_candidate.contract_seed_fixture_v1(
       'isolation_guard', 2, interval '10 minutes') AS fixture) seeded
\gset isolation_

BEGIN ISOLATION LEVEL REPEATABLE READ;
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'SELECT * FROM finality_activation_fence_candidate.settle_v1(%L,%L)',
    :'isolation_decision_id',
    finality_activation_fence_candidate.contract_uuid_v1(
      'isolation_guard:settle-rr')),
  '55000');
COMMIT;
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'repeatable_read_settlement_rejected_without_mutation',
  NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.settlement_effects)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.decision_activation_bindings)
  AND (SELECT generation = 1
       FROM finality_activation_fence_candidate.trust_fence WHERE singleton),
  'settlement under a stale snapshot created a binding, effect, or generation change');

BEGIN ISOLATION LEVEL SERIALIZABLE;
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'SELECT * FROM finality_activation_fence_candidate.invalidate_v1(' ||
    '''PROVIDER_MANIFEST'',%L,%L)',
    :'isolation_source_a_id',
    finality_activation_fence_candidate.contract_uuid_v1(
      'isolation_guard:invalidate-serializable')),
  '55000');
COMMIT;
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'serializable_invalidation_rejected_without_mutation',
  NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.trust_invalidations)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.effect_dispositions)
  AND (SELECT generation = 1
       FROM finality_activation_fence_candidate.trust_fence WHERE singleton),
  'invalidation under a stale snapshot created a receipt, disposition, or generation change');

BEGIN ISOLATION LEVEL REPEATABLE READ;
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'SELECT * FROM finality_activation_fence_candidate.' ||
    'record_late_contradiction_v1(%L,%L,' ||
    'decode(repeat(''c4'',32),''hex''),%L)',
    :'isolation_decision_id', :'isolation_source_a_id',
    finality_activation_fence_candidate.contract_uuid_v1(
      'isolation_guard:late-rr')),
  '55000');
COMMIT;
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'repeatable_read_late_contradiction_rejected_without_mutation',
  NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.late_attestations)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.trust_invalidations)
  AND (SELECT generation = 1
       FROM finality_activation_fence_candidate.trust_fence WHERE singleton),
  'late contradiction under a stale snapshot created evidence or invalidation');

BEGIN ISOLATION LEVEL SERIALIZABLE;
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'INSERT INTO finality_activation_fence_candidate.trust_invalidations (' ||
    'idempotency_key,cause_kind,cause_id,request_fingerprint_sha256,' ||
    'generation_before,generation_after,effect_upper_sequence,' ||
    'examined_count,held_count,in_flight_uncertain_count,published_count,' ||
    'acknowledged_count,effect_set_digest,receipt_digest,created_at) VALUES (' ||
    '%L,''PROVIDER_MANIFEST'',%L,decode(repeat(''11'',32),''hex''),' ||
    '1,2,0,0,0,0,0,0,decode(repeat(''22'',32),''hex''),' ||
    'decode(repeat(''33'',32),''hex''),clock_timestamp())',
    finality_activation_fence_candidate.contract_uuid_v1(
      'isolation_guard:direct-insert-serializable'),
    :'isolation_source_a_id'),
  '55000');
COMMIT;
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'serializable_direct_invalidation_insert_rejected_without_mutation',
  NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.trust_invalidations)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.effect_dispositions)
  AND (SELECT generation = 1
       FROM finality_activation_fence_candidate.trust_fence WHERE singleton),
  'direct invalidation INSERT bypassed the READ COMMITTED visibility requirement');

SELECT * FROM finality_activation_fence_candidate.settle_v1(
  :'isolation_decision_id',
  finality_activation_fence_candidate.contract_uuid_v1(
    'isolation_guard:settle-read-committed'))
\gset isolation_settle_
BEGIN ISOLATION LEVEL REPEATABLE READ;
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'SELECT * FROM finality_activation_fence_candidate.outbound_admit_v1(%L,''CLAIM'')',
    :'isolation_settle_result_effect_id'),
  '55000');
COMMIT;
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'repeatable_read_outbound_rejected_without_mutation',
  (SELECT count(*) = 1 AND min(state) = 'PENDING'
     FROM finality_activation_fence_candidate.settlement_effects)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.effect_admissions)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.effect_admission_denials)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.trust_invalidations)
  AND (SELECT generation = 1
       FROM finality_activation_fence_candidate.trust_fence WHERE singleton),
  'outbound admission under a stale snapshot claimed, denied, or contained an effect');

SELECT finality_activation_fence_candidate.contract_reset_v1();

SELECT pg_temp.expect_state(
  $$SELECT * FROM finality_activation_fence_candidate.invalidate_v1(
       NULL,
       '00000000-0000-0000-0000-000000000001'::uuid,
       '00000000-0000-0000-0000-000000000002'::uuid)$$,
  '22023');
SELECT pg_temp.expect_state(
  $$SELECT * FROM finality_activation_fence_candidate.outbound_admit_v1(
       '00000000-0000-0000-0000-000000000001'::uuid, NULL)$$,
  '22023');
SELECT pg_temp.expect_state(
  $$SELECT * FROM finality_activation_fence_candidate.record_late_contradiction_v1(
       '00000000-0000-0000-0000-000000000001'::uuid,
       '00000000-0000-0000-0000-000000000002'::uuid,
       NULL,
       '00000000-0000-0000-0000-000000000003'::uuid)$$,
  '22023');
SELECT pg_temp.expect_state(
  $$SELECT finality_activation_fence_candidate.test_seed_history_v1(
       NULL, 1, true, false)$$,
  '22023');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'nullable_writer_arguments_rejected_without_mutation',
  NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.trust_invalidations)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.effect_admissions)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.late_attestations)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.historical_facts)
  AND (SELECT generation = 1
       FROM finality_activation_fence_candidate.trust_fence WHERE singleton),
  'NULL writer arguments mutated invalidation, outbound, late, or history state');

SELECT fixture ->> 'source_a_id' AS source_a_id
FROM (SELECT finality_activation_fence_candidate.contract_seed_fixture_v1(
       'direct_dml_fence', 2, interval '10 minutes') AS fixture) seeded
\gset direct_dml_
INSERT INTO finality_activation_fence_candidate.trust_invalidations (
  idempotency_key, cause_kind, cause_id, request_fingerprint_sha256,
  generation_before, generation_after, effect_upper_sequence,
  examined_count, held_count, in_flight_uncertain_count, published_count,
  acknowledged_count, effect_set_digest, receipt_digest, created_at
) VALUES (
  finality_activation_fence_candidate.contract_uuid_v1(
    'direct_dml_fence:invalidate-op'),
  'PROVIDER_MANIFEST', :'direct_dml_source_a_id',
  finality_activation_fence_candidate.test_digest_v1('direct_dml_fence:spoof-request'),
  99, 100, 99, 99, 99, 0, 0, 0,
  finality_activation_fence_candidate.test_digest_v1('direct_dml_fence:spoof-effects'),
  finality_activation_fence_candidate.test_digest_v1('direct_dml_fence:spoof-receipt'),
  pg_catalog.clock_timestamp() - interval '1 day'
)
RETURNING id AS invalidation_id
\gset direct_dml_
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'direct_invalidation_dml_is_exclusively_derived',
  (SELECT generation = 2
     FROM finality_activation_fence_candidate.trust_fence WHERE singleton)
  AND (SELECT count(*) = 1
              AND min(generation_before) = 1 AND min(generation_after) = 2
              AND min(effect_upper_sequence) = 0
              AND min(examined_count) = 0
              AND min(held_count) = 0
              AND bool_and(octet_length(effect_set_digest) = 32)
              AND bool_and(octet_length(receipt_digest) = 32)
       FROM finality_activation_fence_candidate.trust_invalidations
       WHERE id = :'direct_dml_invalidation_id'),
  'a direct receipt INSERT retained spoofed horizon data or bypassed the exclusive generation fence');
SELECT finality_activation_fence_candidate.contract_reset_v1();

SELECT finality_activation_fence_candidate.test_seed_history_v1(1, 1, true, false)
  AS provable_id \gset history_
SELECT finality_activation_fence_candidate.test_seed_history_v1(1, 2, true, false)
  AS ambiguous_id \gset history_
SELECT finality_activation_fence_candidate.test_seed_history_v1(0, 0, true, false)
  AS unprovable_id \gset history_
SELECT finality_activation_fence_candidate.test_seed_history_v1(1, 1, false, false)
  AS revoked_id \gset history_
SELECT finality_activation_fence_candidate.test_seed_history_v1(1, 1, true, true)
  AS escaped_id \gset history_

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'historical_preflight_never_fabricates_provenance',
  finality_activation_fence_candidate.classify_history_v1(:'history_provable_id') = 'PROVABLE'
  AND finality_activation_fence_candidate.classify_history_v1(:'history_ambiguous_id') = 'AMBIGUOUS'
  AND finality_activation_fence_candidate.classify_history_v1(:'history_unprovable_id') = 'UNPROVABLE'
  AND finality_activation_fence_candidate.classify_history_v1(:'history_revoked_id') = 'REVOKED_OR_STALE'
  AND finality_activation_fence_candidate.classify_history_v1(:'history_escaped_id') = 'ESCAPED_EFFECT'
  AND NOT EXISTS (
    SELECT 1 FROM finality_activation_fence_candidate.decision_activation_bindings),
  'bounded history is classified read-only and no binding is synthesized');

SELECT pg_temp.expect_state(
  'SELECT finality_activation_fence_candidate.backfill_history_v1()',
  '55000');

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'historical_backfill_remains_disabled',
  (SELECT count(*) = 5
     FROM finality_activation_fence_candidate.historical_facts)
  AND NOT EXISTS (
    SELECT 1 FROM finality_activation_fence_candidate.decision_activation_bindings),
  'even PROVABLE history is not backfilled by the isolated candidate');

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'duplicate_group_rejected',
  finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'duplicate_group', '23514'),
  'one provider group cannot occupy both activated source slots');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'duplicate_manifest_rejected',
  finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'duplicate_manifest', '23514'),
  'one provider manifest cannot occupy both activated source slots');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'duplicate_principal_rejected',
  finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'duplicate_principal', '23514'),
  'one finality principal cannot cast both votes');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'duplicate_deployment_control_rejected',
  finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'duplicate_deployment', '23514'),
  'one collector deployment cannot cast both votes');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'missing_approval_rejected',
  finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'missing_approval', '23502'),
  'both Security and Operations approval identities are mandatory');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'same_approval_user_rejected',
  finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'same_approval_user', '23514'),
  'Security and Operations approval identities must differ');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'same_approval_evidence_rejected',
  finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'same_approval_evidence', '23514'),
  'Security and Operations evidence digests must differ');

-- These equal-value fixtures prove only database-level disjointness checks.
-- They are not a substitute for the absent signature/DNS/live verifier.
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'obvious_external_control_aliases_rejected_by_model',
  finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'same_legal_entity', '23514')
  AND finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'same_dns_origin', '23514')
  AND finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'same_cloud_tenant', '23514')
  AND finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'same_backend', '23514')
  AND finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'same_credential_admin', '23514')
  AND finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'same_billing_control', '23514')
  AND finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'same_reviewer', '23514'),
  'identical submitted controls cannot be admitted as two sources');

SELECT finality_activation_fence_candidate.contract_reset_v1();
SELECT pg_temp.expect_state(
  $$INSERT INTO finality_activation_fence_candidate.source_states (
      id, external_receipt_id, source_slot, group_id, group_config_version,
      manifest_id, manifest_version, provider_id, endpoint_id, principal_name,
      binding_id, deployment_control_sha256, credential_admin_sha256,
      active, manifest_valid_until, created_at)
    VALUES (
      finality_activation_fence_candidate.contract_uuid_v1('opaque:no-activation:source'),
      finality_activation_fence_candidate.contract_uuid_v1('opaque:no-activation:receipt'),
      'A', finality_activation_fence_candidate.contract_uuid_v1('opaque:group'), 1,
      finality_activation_fence_candidate.contract_uuid_v1('opaque:manifest'), 1,
      finality_activation_fence_candidate.contract_uuid_v1('opaque:provider'),
      finality_activation_fence_candidate.contract_uuid_v1('opaque:endpoint'),
      'opaque_principal',
      finality_activation_fence_candidate.contract_uuid_v1('opaque:binding'),
      finality_activation_fence_candidate.test_digest_v1('opaque:deployment'),
      finality_activation_fence_candidate.test_digest_v1('opaque:credential'),
      true, clock_timestamp() + interval '10 minutes', clock_timestamp())$$,
  '23503');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'opaque_sources_without_activation_rejected',
  NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.source_states)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.external_receipts),
  'unactivated opaque source claims cannot enter the authoritative model');

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'one_group_fails_closed',
  finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'one_group', 2, interval '10 minutes', '23514'),
  'one selected source cannot satisfy a two-source policy');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'activation_evidence_pair_mismatch_fails_closed',
  finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'pair_mismatch', 2, interval '10 minutes', '23514')
  AND finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'manifest_pair_mismatch', 2, interval '10 minutes', '23514')
  AND finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'principal_pair_mismatch', 2, interval '10 minutes', '23514')
  AND finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'binding_pair_mismatch', 2, interval '10 minutes', '23514'),
  'selected evidence must equal the activated source, manifest, principal, and binding pair');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'event_or_receipt_mismatch_fails_closed',
  finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'event_mismatch', 2, interval '10 minutes', '23514')
  AND finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'failed_receipt', 2, interval '10 minutes', '23514')
  AND finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'fact_contradictory', 2, interval '10 minutes', '55000')
  AND finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'late_contradictory', 2, interval '10 minutes', '23514'),
  'canonical event mismatch, failed execution, and contradiction create no effect');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'quorum_greater_than_two_fails_55000',
  finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'quorum_three', 3, interval '10 minutes', '55000'),
  'V1 must not silently accept two members of a larger quorum');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'future_decision_time_fails_closed',
  finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'future_decision', 2, interval '10 minutes', '23514'),
  'a decision timestamp later than the settlement DB clock cannot create an effect');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'activation_expiry_margin_fails_closed',
  finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'activation_expired_margin', 2, interval '10 minutes', '23514'),
  'activation validity at exactly DB-now plus 30 seconds is rejected');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'external_receipt_expiry_margin_fails_closed',
  finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'receipt_expired_margin', 2, interval '10 minutes', '23514'),
  'external receipt validity at exactly DB-now plus 30 seconds is rejected');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'inactive_source_cannot_enter_authoritative_model',
  finality_activation_fence_candidate.contract_expect_seed_failure_v1(
    'source_inactive', '23514'),
  'inactive selected sources fail closed before settlement');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'manifest_expiry_margin_fails_closed',
  finality_activation_fence_candidate.contract_expect_settle_failure_v1(
    'manifest_expired', 2, interval '10 minutes', '23514'),
  'a selected manifest at the 30-second boundary cannot settle');

SELECT finality_activation_fence_candidate.contract_reset_v1();
SELECT fixture ->> 'decision_id' AS decision_id
FROM (SELECT finality_activation_fence_candidate.contract_seed_fixture_v1(
       'effect_binding_mismatch', 2, interval '10 minutes') AS fixture) seeded
\gset binding_mismatch_
SELECT * FROM finality_activation_fence_candidate.settle_v1(
  :'binding_mismatch_decision_id',
  finality_activation_fence_candidate.contract_uuid_v1(
    'effect_binding_mismatch:settle-op'))
\gset binding_mismatch_settle_
BEGIN;
SET LOCAL session_replication_role = 'replica';
UPDATE finality_activation_fence_candidate.settlement_effects
SET binding_digest =
  finality_activation_fence_candidate.test_digest_v1(
    'effect_binding_mismatch:corrupt-effect-binding')
WHERE id = :'binding_mismatch_settle_result_effect_id';
COMMIT;
SELECT * FROM finality_activation_fence_candidate.outbound_admit_v1(
  :'binding_mismatch_settle_result_effect_id', 'CLAIM')
\gset binding_mismatch_outbound_
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'outbound_rejects_effect_binding_digest_mismatch',
  NOT :'binding_mismatch_outbound_result_authorized'::boolean
  AND :'binding_mismatch_outbound_result_state' = 'HELD'
  AND (SELECT count(*) = 1 AND min(reason) = 'PROVENANCE_MISMATCH'
       FROM finality_activation_fence_candidate.effect_admission_denials)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.effect_admissions),
  'an effect whose binding digest differs from its immutable binding remained deliverable');

SELECT finality_activation_fence_candidate.contract_reset_v1();
SELECT fixture ->> 'decision_id' AS decision_id
FROM (SELECT finality_activation_fence_candidate.contract_seed_fixture_v1(
       'effect_generation_mismatch', 2, interval '10 minutes') AS fixture) seeded
\gset generation_mismatch_
SELECT * FROM finality_activation_fence_candidate.settle_v1(
  :'generation_mismatch_decision_id',
  finality_activation_fence_candidate.contract_uuid_v1(
    'effect_generation_mismatch:settle-op'))
\gset generation_mismatch_settle_
BEGIN;
SET LOCAL session_replication_role = 'replica';
UPDATE finality_activation_fence_candidate.settlement_effects
SET trust_generation = trust_generation + 1
WHERE id = :'generation_mismatch_settle_result_effect_id';
COMMIT;
SELECT * FROM finality_activation_fence_candidate.outbound_admit_v1(
  :'generation_mismatch_settle_result_effect_id', 'CLAIM')
\gset generation_mismatch_outbound_
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'outbound_rejects_effect_binding_generation_mismatch',
  NOT :'generation_mismatch_outbound_result_authorized'::boolean
  AND :'generation_mismatch_outbound_result_state' = 'HELD'
  AND (SELECT count(*) = 1 AND min(reason) = 'PROVENANCE_MISMATCH'
       FROM finality_activation_fence_candidate.effect_admission_denials)
  AND NOT EXISTS (SELECT 1 FROM finality_activation_fence_candidate.effect_admissions),
  'an effect whose trust generation differs from its immutable binding remained deliverable');

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'all_trust_invalidation_causes_fence_new_settlement',
  finality_activation_fence_candidate.contract_expect_invalidated_failure_v1(
    'revoked_activation', 'ACTIVATION')
  AND finality_activation_fence_candidate.contract_expect_invalidated_failure_v1(
    'revoked_external_receipt', 'EXTERNAL_RECEIPT')
  AND finality_activation_fence_candidate.contract_expect_invalidated_failure_v1(
    'revoked_manifest', 'PROVIDER_MANIFEST')
  AND finality_activation_fence_candidate.contract_expect_invalidated_failure_v1(
    'disabled_principal', 'PRINCIPAL')
  AND finality_activation_fence_candidate.contract_expect_invalidated_failure_v1(
    'disabled_collector_binding', 'COLLECTOR_BINDING')
  AND finality_activation_fence_candidate.contract_expect_invalidated_failure_v1(
    'disabled_provider_group', 'PROVIDER_GROUP')
  AND finality_activation_fence_candidate.contract_expect_invalidated_failure_v1(
    'disabled_provider', 'PROVIDER')
  AND finality_activation_fence_candidate.contract_expect_invalidated_failure_v1(
    'disabled_endpoint', 'ENDPOINT'),
  'every covered trust transition increments once and leaves zero settlement effects');

SELECT finality_activation_fence_candidate.contract_reset_v1();
SELECT fixture ->> 'decision_id' AS decision_id,
       fixture ->> 'receipt_id' AS receipt_id,
       fixture ->> 'source_a_id' AS source_a_id,
       fixture ->> 'source_b_id' AS source_b_id
FROM (SELECT finality_activation_fence_candidate.contract_seed_fixture_v1(
       'positive_exact_pair', 2, interval '10 minutes') AS fixture) seeded
\gset positive_

SELECT * FROM finality_activation_fence_candidate.settle_v1(
  :'positive_decision_id',
  finality_activation_fence_candidate.contract_uuid_v1('positive_exact_pair:settle-op'))
\gset positive_settle_

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'positive_exact_activation_bound_settlement',
  :'positive_settle_result_state' = 'PENDING'
  AND NOT :'positive_settle_result_replayed'::boolean
  AND :'positive_settle_result_trust_generation'::bigint = 1
  AND (SELECT count(*) = 1
       FROM finality_activation_fence_candidate.decision_activation_bindings
       WHERE decision_id = :'positive_decision_id')
  AND (SELECT count(*) = 1 AND min(state) = 'PENDING'
       FROM finality_activation_fence_candidate.settlement_effects
       WHERE decision_id = :'positive_decision_id')
  AND (SELECT
         binding.external_receipt_id = :'positive_receipt_id'::uuid
         AND binding.required_independent_groups = 2
         AND binding.source_state_ids @>
             ARRAY[:'positive_source_a_id'::uuid, :'positive_source_b_id'::uuid]
         AND cardinality(binding.provider_group_ids) = 2
         AND cardinality(binding.provider_group_config_versions) = 2
         AND cardinality(binding.provider_manifest_ids) = 2
         AND cardinality(binding.provider_manifest_versions) = 2
         AND cardinality(binding.endpoint_ids) = 2
         AND cardinality(binding.principal_names) = 2
         AND cardinality(binding.deployment_control_sha256) = 2
         AND cardinality(binding.attestation_ids) = 2
         AND binding.activation_valid_until > binding.validated_at + interval '30 seconds'
         AND binding.external_receipt_valid_until > binding.validated_at + interval '30 seconds'
         AND octet_length(binding.fact_snapshot_digest) = 32
         AND octet_length(binding.source_snapshot_digest) = 32
         AND octet_length(binding.evidence_snapshot_digest) = 32
         AND octet_length(binding.binding_digest) = 32
       FROM finality_activation_fence_candidate.decision_activation_bindings binding
       WHERE binding.decision_id = :'positive_decision_id'),
  'one candidate effect binds the exact immutable two-source activation provenance');

SELECT * FROM finality_activation_fence_candidate.settle_v1(
  :'positive_decision_id',
  finality_activation_fence_candidate.contract_uuid_v1('positive_exact_pair:settle-op'))
\gset positive_replay_
SELECT * FROM finality_activation_fence_candidate.settle_v1(
  :'positive_decision_id',
  finality_activation_fence_candidate.contract_uuid_v1('positive_exact_pair:alternate-op'))
\gset positive_derived_replay_

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'byte_identical_binding_replay_only',
  :'positive_replay_result_replayed'::boolean
  AND :'positive_derived_replay_result_replayed'::boolean
  AND :'positive_replay_result_effect_id'::uuid =
      :'positive_settle_result_effect_id'::uuid
  AND :'positive_derived_replay_result_effect_id'::uuid =
      :'positive_settle_result_effect_id'::uuid
  AND (SELECT count(*) = 1
       FROM finality_activation_fence_candidate.decision_activation_bindings)
  AND (SELECT count(*) = 1
       FROM finality_activation_fence_candidate.settlement_effects),
  'identical derived provenance returns the original binding/effect without mutation');

SELECT fixture ->> 'decision_id' AS decision_id
FROM (SELECT finality_activation_fence_candidate.contract_seed_fixture_v1(
       'idempotency_conflict_second', 2, interval '10 minutes') AS fixture) seeded
\gset conflict_
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'SELECT * FROM finality_activation_fence_candidate.settle_v1(%L,%L)',
    :'conflict_decision_id',
    finality_activation_fence_candidate.contract_uuid_v1('positive_exact_pair:settle-op')),
  'W2E01');
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'settlement_idempotency_conflict_has_zero_second_effect',
  (SELECT count(*) = 1 FROM finality_activation_fence_candidate.settlement_effects)
  AND NOT EXISTS (
    SELECT 1 FROM finality_activation_fence_candidate.decision_activation_bindings
    WHERE decision_id = :'conflict_decision_id'),
  'one idempotency key cannot bind another decision');

-- External signature and live DNS/deployment verification are intentionally
-- absent.  The database model passed above is not reported as H1 closure.

SELECT * FROM finality_activation_fence_candidate.invalidate_v1(
  'PROVIDER_MANIFEST', :'positive_source_a_id',
  finality_activation_fence_candidate.contract_uuid_v1('positive_exact_pair:invalidation-op'))
\gset containment_

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'unified_invalidation_receipt_and_immediate_hold',
  NOT :'containment_result_replayed'::boolean
  AND :'containment_result_generation_before'::bigint = 1
  AND :'containment_result_generation_after'::bigint = 2
  AND :'containment_result_examined_count'::bigint = 1
  AND :'containment_result_held_count'::bigint = 1
  AND :'containment_result_in_flight_uncertain_count'::bigint = 0
  AND :'containment_result_published_count'::bigint = 0
  AND :'containment_result_acknowledged_count'::bigint = 0
  AND (SELECT generation = 2
       FROM finality_activation_fence_candidate.trust_fence WHERE singleton)
  AND (SELECT count(*) = 1 AND bool_and(state = 'HELD')
       FROM finality_activation_fence_candidate.settlement_effects)
  AND (SELECT count(*) = 1 AND bool_and(classification = 'HELD')
       FROM finality_activation_fence_candidate.effect_dispositions)
  AND (SELECT invalidation.effect_upper_sequence =
             (SELECT max(effect_sequence)
              FROM finality_activation_fence_candidate.settlement_effects)
         AND invalidation.examined_count =
             (SELECT count(*) FROM finality_activation_fence_candidate.effect_dispositions
              WHERE invalidation_id = invalidation.id)
         AND invalidation.effect_set_digest =
             finality_activation_fence_candidate.digest_jsonb_v1(
               pg_catalog.jsonb_build_array(
                 'W2CPAY_TRUST_INVALIDATION_EFFECT_SET_V1',
                 invalidation.effect_upper_sequence::text,
                 (SELECT coalesce(
                    pg_catalog.jsonb_agg(
                      pg_catalog.jsonb_build_array(
                        disposition.effect_id::text,
                        disposition.effect_sequence::text,
                        disposition.prior_state,
                        disposition.classification,
                        pg_catalog.encode(disposition.disposition_digest, 'hex'))
                      ORDER BY disposition.effect_sequence, disposition.effect_id),
                    '[]'::jsonb)
                  FROM finality_activation_fence_candidate.effect_dispositions disposition
                  WHERE disposition.invalidation_id = invalidation.id)))
       FROM finality_activation_fence_candidate.trust_invalidations invalidation
       WHERE invalidation.id = :'containment_result_invalidation_id'),
  'revocation returns only after exact upper-bound containment and canonical effect-set digest');

SELECT * FROM finality_activation_fence_candidate.invalidate_v1(
  'PROVIDER_MANIFEST', :'positive_source_a_id',
  finality_activation_fence_candidate.contract_uuid_v1('positive_exact_pair:invalidation-op'))
\gset containment_replay_
SELECT finality_activation_fence_candidate.assert_contract_v1(
  'invalidation_replay_is_exactly_once',
  :'containment_replay_result_replayed'::boolean
  AND :'containment_replay_result_invalidation_id'::uuid =
      :'containment_result_invalidation_id'::uuid
  AND (SELECT generation = 2
       FROM finality_activation_fence_candidate.trust_fence WHERE singleton)
  AND (SELECT count(*) = 1
       FROM finality_activation_fence_candidate.trust_invalidations)
  AND (SELECT count(*) = 1
       FROM finality_activation_fence_candidate.effect_dispositions),
  'retrying an acknowledged invalidation cannot advance generation or duplicate containment');

SELECT pg_temp.expect_state(
  pg_catalog.format(
    'UPDATE finality_activation_fence_candidate.decision_activation_bindings SET policy_version=policy_version+1 WHERE decision_id=%L',
    :'positive_decision_id'), '42501');
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'DELETE FROM finality_activation_fence_candidate.decision_activation_bindings WHERE decision_id=%L',
    :'positive_decision_id'), '42501');
SELECT pg_temp.expect_state(
  'TRUNCATE finality_activation_fence_candidate.decision_activation_bindings',
  '0A000');
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'UPDATE finality_activation_fence_candidate.trust_invalidations SET cause_kind=''ENDPOINT'' WHERE id=%L',
    :'containment_result_invalidation_id'), '42501');
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'DELETE FROM finality_activation_fence_candidate.trust_invalidations WHERE id=%L',
    :'containment_result_invalidation_id'), '42501');
SELECT pg_temp.expect_state(
  'TRUNCATE finality_activation_fence_candidate.trust_invalidations',
  '0A000');
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'UPDATE finality_activation_fence_candidate.settlement_effects SET decision_id=%L WHERE id=%L',
    :'conflict_decision_id', :'positive_settle_result_effect_id'), '42501');
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'DELETE FROM finality_activation_fence_candidate.settlement_effects WHERE id=%L',
    :'positive_settle_result_effect_id'), '42501');
SELECT pg_temp.expect_state(
  'TRUNCATE finality_activation_fence_candidate.settlement_effects',
  '0A000');
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'UPDATE finality_activation_fence_candidate.effect_dispositions SET classification=''PUBLISHED'' WHERE invalidation_id=%L',
    :'containment_result_invalidation_id'), '42501');
SELECT pg_temp.expect_state(
  'TRUNCATE finality_activation_fence_candidate.effect_dispositions',
  '42501');
SELECT pg_temp.expect_state(
  pg_catalog.format(
    'DELETE FROM finality_activation_fence_candidate.finality_facts WHERE decision_id=%L',
    :'positive_decision_id'), '42501');
SELECT pg_temp.expect_state(
  $$UPDATE finality_activation_fence_candidate.trust_fence
      SET generation=generation+1,updated_at=clock_timestamp()
      WHERE singleton$$, '42501');

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'binding_invalidation_effect_truncate_and_cascade_are_immutable',
  (SELECT count(*) = 1 FROM finality_activation_fence_candidate.decision_activation_bindings)
  AND (SELECT count(*) = 1 FROM finality_activation_fence_candidate.settlement_effects)
  AND (SELECT count(*) = 1 FROM finality_activation_fence_candidate.trust_invalidations)
  AND (SELECT count(*) = 1 FROM finality_activation_fence_candidate.effect_dispositions)
  AND (SELECT generation = 2
       FROM finality_activation_fence_candidate.trust_fence WHERE singleton),
  'row mutation, delete, truncate, cascading removal, and direct generation advance changed nothing');

DO $acl_denial$
BEGIN
  BEGIN
    EXECUTE 'SET LOCAL ROLE w2cpay_api';
    PERFORM count(*)
    FROM finality_activation_fence_candidate.settlement_effects;
    RAISE EXCEPTION 'runtime role unexpectedly entered candidate schema';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$acl_denial$;

SELECT finality_activation_fence_candidate.assert_contract_v1(
  'runtime_acl_denial_executable',
  current_user = session_user,
  'runtime-role denial rolled back without changing the invoking identity');

DO $assertion_ledger$
DECLARE
  failed text;
  assertion_count integer;
BEGIN
  SELECT pg_catalog.string_agg(assertion_name, ',' ORDER BY assertion_name),
         count(*)
  INTO failed, assertion_count
  FROM finality_activation_fence_candidate.contract_assertions
  WHERE NOT passed;
  IF failed IS NOT NULL THEN
    RAISE EXCEPTION 'failed static assertions: %', failed;
  END IF;
  SELECT count(*) INTO assertion_count
  FROM finality_activation_fence_candidate.contract_assertions;
  IF assertion_count < 32 THEN
    RAISE EXCEPTION 'static assertion ledger incomplete: %', assertion_count;
  END IF;
END
$assertion_ledger$;

SELECT 'H1_EXTERNAL_ADMISSION_UNSATISFIED|signature_verifier=ABSENT|live_deployment_gate=ABSENT';
SELECT 'FINALITY_ACTIVATION_FENCE_STATIC_OK|1';
