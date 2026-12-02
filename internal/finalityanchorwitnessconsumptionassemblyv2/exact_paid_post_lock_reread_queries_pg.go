package finalityanchorwitnessconsumptionassemblyv2

const exactPaidBusinessRootBindingRereadQueryV1 = `SELECT
  database_role::text,
  business_root_id::text,
  runtime_mode,
  active
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings
WHERE database_role = session_user
ORDER BY database_role`

const exactPaidOwnerSourceRereadQueryV1 = `SELECT
  e.effect_id,
  e.intent_id,
  e.principal_id,
  e.state_namespace,
  e.operation,
  e.idempotency_key,
  e.mutation_request_sha256,
  e.canonical_request_raw,
  e.policy_revision,
  e.endpoint_manifest_sha256,
  e.effect_payload_operation_id,
  e.effect_payload_target_aggregate_id,
  e.effect_payload_expected_aggregate_version,
  e.effect_payload_expected_aggregate_state_sha256,
  e.effect_payload_next_aggregate_version,
  e.effect_payload_next_aggregate_state_sha256,
  e.active,
  d.intent_id,
  d.effect_id,
  d.principal_id,
  d.state_namespace,
  d.operation,
  d.idempotency_key,
  d.mutation_request_sha256,
  d.canonical_request_raw,
  d.endpoint_manifest_sha256,
  d.policy_revision,
  d.phase,
  d.canonical_intent_sha256,
  d.canonical_intent_raw,
  d.created_at
FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations AS e
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents AS d
  ON d.effect_id = e.effect_id AND d.intent_id = e.intent_id
WHERE e.effect_id = $1
ORDER BY e.effect_id`

const exactPaidCarrierRereadQueryV1 = `SELECT
  effect_id,
  intent_id,
  outbox_id,
  payload_raw,
  payload_sha256
FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
WHERE effect_id = $1
ORDER BY effect_id`

const exactPaidAdmissionFenceRereadQueryV1 = `SELECT
  j.intent_id,
  j.durable_intent_sha256,
  j.locked_intent_sha256,
  j.effect_id,
  j.principal_id,
  j.state_namespace,
  j.operation,
  j.idempotency_key,
  j.mutation_request_sha256,
  j.endpoint_policy_sha256,
  j.policy_revision,
  j.record_raw,
  j.record_sha256,
  j.verified_at,
  j.valid_through,
  j.admitted_at,
  j.outcome_sha256,
  t.effect_id,
  t.intent_id,
  t.record_sha256,
  t.outcome_sha256,
  s.intent_id,
  s.state_namespace,
  s.before_state_raw,
  s.before_state_sha256,
  s.after_state_raw,
  s.after_state_sha256,
  s.record_sha256,
  o.outbox_id,
  o.intent_id,
  o.effect_id,
  o.record_sha256,
  o.policy_revision,
  o.before_state_sha256,
  o.after_state_sha256,
  o.payload_raw,
  o.payload_sha256,
  f.armed_fence_sha256,
  f.armed_fence_raw,
  f.fence_spec_sha256,
  f.fence_spec_raw,
  f.phase,
  f.durable_intent_sha256,
  f.intent_id,
  f.effect_id,
  f.principal_id,
  f.witness_namespace,
  f.operation,
  f.idempotency_key,
  f.mutation_request_sha256,
  f.endpoint_manifest_sha256,
  f.policy_revision,
  f.current_witness_policy_sha256,
  f.principal_binding_sha256,
  f.server_ca_generation,
  f.server_ca_bundle_sha256,
  f.mapping_generation,
  f.client_certificate_spki_sha256,
  f.consumed_fence_raw,
  f.consumed_fence_sha256,
  f.consumed_record_sha256,
  f.stored_consumption_outcome_sha256,
  f.armed_at,
  f.consumed_at
FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals AS j
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones AS t
  ON t.effect_id = j.effect_id AND t.intent_id = j.intent_id
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations AS s
  ON s.intent_id = j.intent_id
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox AS o
  ON o.intent_id = j.intent_id AND o.effect_id = j.effect_id
JOIN w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences AS f
  ON f.intent_id = j.intent_id AND f.effect_id = j.effect_id
WHERE j.effect_id = $1 AND f.phase = 'CONSUMED'
ORDER BY j.effect_id`

const exactPaidChainAssetRereadQueryV1 = `SELECT
  id,
  currency_id,
  network,
  chain_id,
  asset_code,
  token_standard,
  contract_address,
  contract_address_canonical,
  decimals,
  finality_policy,
  status,
  config_version,
  created_at,
  updated_at
FROM chain.chain_assets
WHERE id = $1
ORDER BY id`

const exactPaidTransactionRereadQueryV1 = `SELECT
  id,
  network,
  chain_asset_id,
  txid,
  event_index,
  block_number,
  block_hash,
  token_contract,
  from_address,
  to_address,
  from_address_canonical,
  to_address_canonical,
  amount,
  amount_atomic,
  transaction_status,
  confirmation_status,
  finality_status,
  match_status,
  block_timestamp,
  raw_payload,
  first_seen_at,
  confirmed_at,
  created_at,
  finality_decision_id,
  discovery_contract_version,
  discovery_provider_group_id,
  discovery_provider_group_config_version,
  discovery_provider_id,
  discovery_provider_config_version,
  discovery_endpoint_id,
  discovery_endpoint_config_version,
  discovery_event_fingerprint_sha256,
  raw_response_digest_sha256,
  last_seen_at,
  canonical_evidence_digest_sha256
FROM chain.blockchain_transactions
WHERE id = $1
ORDER BY id`

const exactPaidFinalityPolicyRereadQueryV1 = `SELECT
  chain_asset_id,
  policy_version,
  required_independent_groups,
  attestation_max_age_seconds,
  max_future_skew_seconds,
  not_found_solidified_margin_blocks,
  recheck_interval_seconds,
  failure_threshold,
  base_backoff_seconds,
  max_backoff_seconds,
  status,
  updated_at
FROM chain.chain_finality_policies
WHERE chain_asset_id = $1
ORDER BY chain_asset_id`

const exactPaidFinalityDecisionRereadQueryV1 = `SELECT
  id,
  blockchain_transaction_id,
  policy_version,
  required_independent_groups,
  agreed_event_fingerprint_sha256,
  status,
  reason_code,
  decision_version,
  decided_at,
  revoked_at,
  created_at,
  updated_at
FROM chain.chain_finality_decisions
WHERE id = $1
ORDER BY id`

const exactPaidProviderGroupRereadQueryV1 = `SELECT
  provider_group.id,
  provider_group.group_code,
  provider_group.network,
  provider_group.chain_id,
  provider_group.operator_key,
  provider_group.operator_name,
  provider_group.trust_domain,
  provider_group.assurance_type,
  provider_group.expected_network_identity,
  provider_group.status,
  provider_group.status_reason_code,
  provider_group.config_version,
  provider_group.public_metadata,
  provider_group.created_at,
  provider_group.updated_at,
  provider_group.status_changed_at
FROM chain.chain_provider_groups AS provider_group
WHERE provider_group.id IN (
  SELECT evidence.provider_group_id
  FROM chain.chain_finality_decision_evidence AS evidence
  WHERE evidence.decision_id = $1
)
ORDER BY provider_group.id`

const exactPaidProviderRereadQueryV1 = `SELECT
  provider.id,
  provider.provider_group_id,
  provider.provider_code,
  provider.display_name,
  provider.provider_type,
  provider.purpose,
  provider.priority,
  provider.status,
  provider.status_reason_code,
  provider.config_version,
  provider.public_metadata,
  provider.created_at,
  provider.updated_at,
  provider.status_changed_at
FROM chain.chain_providers AS provider
WHERE provider.id IN (
  SELECT attestation.provider_id
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
  WHERE evidence.decision_id = $1
)
ORDER BY provider.id`

const exactPaidProviderEndpointRereadQueryV1 = `SELECT
  endpoint.id,
  endpoint.provider_id,
  endpoint.endpoint_code,
  endpoint.host,
  endpoint.port,
  endpoint.base_path,
  endpoint.auth_scheme,
  endpoint.credential_secret_ref,
  endpoint.credential_fingerprint_sha256,
  endpoint.tls_spki_sha256,
  endpoint.priority,
  endpoint.connect_timeout_ms,
  endpoint.request_timeout_ms,
  endpoint.max_response_bytes,
  endpoint.max_redirects,
  endpoint.status,
  endpoint.status_reason_code,
  endpoint.config_version,
  endpoint.public_metadata,
  endpoint.created_at,
  endpoint.updated_at,
  endpoint.status_changed_at
FROM chain.chain_provider_endpoints AS endpoint
WHERE endpoint.id IN (
  SELECT attestation.endpoint_id
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
  WHERE evidence.decision_id = $1
)
ORDER BY endpoint.id`

const exactPaidLegacyConflictRereadQueryV1 = `SELECT
  chain.payment_fact_has_conflict_v1($1, $2, $3) AS has_conflict
ORDER BY has_conflict`

const exactPaidProvenanceRereadQueryV1 = `SELECT
  provenance.blockchain_transaction_id,
  provenance.aggregation_id,
  provenance.source_a_observation_id,
  provenance.source_b_observation_id,
  provenance.canonical_evidence_sha256,
  provenance.created_at,
  provenance.activation_attestation_id,
  provenance.activation_attribution
FROM chain.chain_discovery_transaction_provenance_v1 AS provenance
WHERE provenance.blockchain_transaction_id = $1
ORDER BY provenance.blockchain_transaction_id`

const exactPaidAggregationRereadQueryV1 = `SELECT
  aggregation.id,
  aggregation.chain_asset_id,
  aggregation.scan_from_block,
  aggregation.scan_through_block,
  aggregation.source_a_observation_id,
  aggregation.source_b_observation_id,
  aggregation.lease_owner,
  aggregation.lease_generation,
  aggregation.lease_expires_at,
  aggregation.status,
  aggregation.result_sha256,
  aggregation.created_at,
  aggregation.committed_at
FROM chain.chain_discovery_aggregations_v3 AS aggregation
WHERE aggregation.id = $1
ORDER BY aggregation.id`

const exactPaidPromotionRereadQueryV1 = `SELECT
  promotion.id,
  promotion.aggregation_id,
  promotion.lease_owner,
  promotion.lease_generation,
  promotion.lease_expires_at,
  promotion.status,
  promotion.promoted_count,
  promotion.promoted_through_block,
  promotion.first_block_hash,
  promotion.last_block_hash,
  promotion.result_sha256,
  promotion.blocked_reason_code,
  promotion.blocked_evidence_sha256,
  promotion.created_at,
  promotion.promoted_at,
  promotion.abandoned_at,
  promotion.recovery_request_id,
  promotion.activation_attestation_id,
  promotion.recovery_v2_request_id
FROM chain.chain_discovery_promotions_v1 AS promotion
WHERE promotion.aggregation_id = $1
ORDER BY promotion.id`

const exactPaidObservationARereadQueryV1 = `SELECT
  observation_a.id,
  observation_a.window_id,
  observation_a.chain_asset_id,
  observation_a.provider_group_id,
  observation_a.provider_manifest_id,
  observation_a.collector_login_role,
  observation_a.scan_from_block,
  observation_a.scan_through_block,
  observation_a.manifest,
  observation_a.events,
  observation_a.payload_sha256,
  observation_a.observed_at,
  observation_a.created_at
FROM chain.chain_discovery_observations_v3 AS observation_a
WHERE observation_a.id = $1
ORDER BY observation_a.id`

const exactPaidObservationBRereadQueryV1 = `SELECT
  observation_b.id,
  observation_b.window_id,
  observation_b.chain_asset_id,
  observation_b.provider_group_id,
  observation_b.provider_manifest_id,
  observation_b.collector_login_role,
  observation_b.scan_from_block,
  observation_b.scan_through_block,
  observation_b.manifest,
  observation_b.events,
  observation_b.payload_sha256,
  observation_b.observed_at,
  observation_b.created_at
FROM chain.chain_discovery_observations_v3 AS observation_b
WHERE observation_b.id = $1
ORDER BY observation_b.id`

const exactPaidObservationProviderGroupsRereadQueryV1 = `SELECT
  provider_group.id,
  provider_group.group_code,
  provider_group.network,
  provider_group.chain_id,
  provider_group.operator_key,
  provider_group.operator_name,
  provider_group.trust_domain,
  provider_group.assurance_type,
  provider_group.expected_network_identity,
  provider_group.status,
  provider_group.status_reason_code,
  provider_group.config_version,
  provider_group.public_metadata,
  provider_group.created_at,
  provider_group.updated_at,
  provider_group.status_changed_at
FROM chain.chain_provider_groups AS provider_group
WHERE provider_group.id IN ($1, $2)
ORDER BY provider_group.id`

const exactPaidProviderManifestsRereadQueryV1 = `SELECT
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
  provider_manifest.valid_until,
  provider_manifest.created_at
FROM chain.chain_provider_manifests AS provider_manifest
WHERE provider_manifest.id IN ($1, $2)
ORDER BY provider_manifest.id`

const exactPaidActivationAttestationRereadQueryV1 = `SELECT
  activation_attestation.id,
  activation_attestation.request_id,
  activation_attestation.provider_group_a_id,
  activation_attestation.provider_manifest_a_id,
  activation_attestation.provider_group_b_id,
  activation_attestation.provider_manifest_b_id,
  activation_attestation.independence_claim_sha256,
  activation_attestation.infrastructure_evidence_sha256,
  activation_attestation.test_report_sha256,
  activation_attestation.security_approval_id,
  activation_attestation.operations_approval_id,
  activation_attestation.valid_from,
  activation_attestation.valid_until,
  activation_attestation.created_at
FROM chain.chain_production_activation_attestations_v1 AS activation_attestation
WHERE activation_attestation.id = $1
ORDER BY activation_attestation.id`

const exactPaidActivationRequestRereadQueryV1 = `SELECT
  activation_request.id,
  activation_request.provider_group_a_id,
  activation_request.provider_manifest_a_id,
  activation_request.provider_group_b_id,
  activation_request.provider_manifest_b_id,
  activation_request.legal_entity_a_sha256,
  activation_request.legal_entity_b_sha256,
  activation_request.asn_a,
  activation_request.asn_b,
  activation_request.cloud_account_a_sha256,
  activation_request.cloud_account_b_sha256,
  activation_request.cloud_region_a,
  activation_request.cloud_region_b,
  activation_request.egress_ip_a,
  activation_request.egress_ip_b,
  activation_request.node_backend_a_sha256,
  activation_request.node_backend_b_sha256,
  activation_request.infrastructure_evidence_sha256,
  activation_request.test_report_sha256,
  activation_request.requester_user_id,
  activation_request.requester_login_role,
  activation_request.idempotency_key_sha256,
  activation_request.request_fingerprint_sha256,
  activation_request.status,
  activation_request.valid_from,
  activation_request.valid_until,
  activation_request.created_at
FROM chain.chain_activation_requests_v1 AS activation_request
WHERE activation_request.id = $1
ORDER BY activation_request.id`

const exactPaidSamePairActivationsRereadQueryV1 = `SELECT
  activation_attestation.id,
  activation_attestation.request_id,
  activation_attestation.provider_group_a_id,
  activation_attestation.provider_manifest_a_id,
  activation_attestation.provider_group_b_id,
  activation_attestation.provider_manifest_b_id,
  activation_attestation.independence_claim_sha256,
  activation_attestation.infrastructure_evidence_sha256,
  activation_attestation.test_report_sha256,
  activation_attestation.security_approval_id,
  activation_attestation.operations_approval_id,
  activation_attestation.valid_from,
  activation_attestation.valid_until,
  activation_attestation.created_at,
  activation_request.id,
  activation_request.provider_group_a_id,
  activation_request.provider_manifest_a_id,
  activation_request.provider_group_b_id,
  activation_request.provider_manifest_b_id,
  activation_request.legal_entity_a_sha256,
  activation_request.legal_entity_b_sha256,
  activation_request.asn_a,
  activation_request.asn_b,
  activation_request.cloud_account_a_sha256,
  activation_request.cloud_account_b_sha256,
  activation_request.cloud_region_a,
  activation_request.cloud_region_b,
  activation_request.egress_ip_a,
  activation_request.egress_ip_b,
  activation_request.node_backend_a_sha256,
  activation_request.node_backend_b_sha256,
  activation_request.infrastructure_evidence_sha256,
  activation_request.test_report_sha256,
  activation_request.requester_user_id,
  activation_request.requester_login_role,
  activation_request.idempotency_key_sha256,
  activation_request.request_fingerprint_sha256,
  activation_request.status,
  activation_request.valid_from,
  activation_request.valid_until,
  activation_request.created_at
FROM chain.chain_production_activation_attestations_v1 AS activation_attestation
JOIN chain.chain_activation_requests_v1 AS activation_request
  ON activation_request.id = activation_attestation.request_id
WHERE activation_attestation.provider_group_a_id = $1
  AND activation_attestation.provider_manifest_a_id = $2
  AND activation_attestation.provider_group_b_id = $3
  AND activation_attestation.provider_manifest_b_id = $4
ORDER BY activation_attestation.id`

const exactPaidSamePairActivationRevocationsRereadQueryV1 = `SELECT
  revocation.id,
  revocation.attestation_id,
  revocation.revoker_user_id,
  revocation.revoker_login_role::text,
  revocation.reason,
  revocation.evidence_sha256,
  revocation.idempotency_key_sha256,
  revocation.request_fingerprint_sha256,
  revocation.revoked_at
FROM chain.chain_production_activation_revocations_v1 AS revocation
JOIN chain.chain_production_activation_attestations_v1 AS activation_attestation
  ON activation_attestation.id = revocation.attestation_id
WHERE activation_attestation.provider_group_a_id = $1
  AND activation_attestation.provider_manifest_a_id = $2
  AND activation_attestation.provider_group_b_id = $3
  AND activation_attestation.provider_manifest_b_id = $4
ORDER BY revocation.attestation_id,
  revocation.id`

const exactPaidLegacyMatchEvidenceRereadQueryV1 = `SELECT
  payments.compute_finalized_exact_match_evidence_v1($1, $2, $3, $4, $5, $6) AS match_evidence_sha256
ORDER BY match_evidence_sha256`

const exactPaidWalletRereadQueryV1 = `SELECT
  wallet_row.id,
  wallet_row.merchant_id,
  wallet_row.chain_asset_id,
  wallet_row.network,
  wallet_row.asset,
  wallet_row.address,
  wallet_row.address_canonical,
  wallet_row.label,
  wallet_row.priority,
  wallet_row.status,
  wallet_row.health_status,
  wallet_row.ownership_status,
  wallet_row.ownership_verified_at,
  wallet_row.ownership_method,
  wallet_row.compliance_status,
  wallet_row.compliance_checked_at,
  wallet_row.compliance_valid_until,
  wallet_row.quarantined_at,
  wallet_row.quarantine_reason,
  wallet_row.daily_limit,
  wallet_row.minimum_amount,
  wallet_row.maximum_amount,
  wallet_row.max_pending_count,
  wallet_row.current_pending_count,
  wallet_row.assignment_sequence,
  wallet_row.version,
  wallet_row.last_assigned_at,
  wallet_row.health_checked_at,
  wallet_row.created_at,
  wallet_row.updated_at
FROM wallet.wallets AS wallet_row
WHERE wallet_row.id = $1
ORDER BY wallet_row.id`

const exactPaidWalletComplianceRereadQueryV1 = `SELECT
  compliance_check.id,
  compliance_check.wallet_id,
  compliance_check.check_type,
  compliance_check.result,
  compliance_check.provider,
  compliance_check.trust_domain,
  compliance_check.block_number,
  compliance_check.block_hash,
  compliance_check.evidence_hash,
  compliance_check.checked_at,
  compliance_check.valid_until,
  compliance_check.error_code,
  compliance_check.created_at
FROM wallet.wallet_compliance_checks AS compliance_check
WHERE compliance_check.wallet_id = $1
ORDER BY compliance_check.checked_at DESC, compliance_check.id DESC
LIMIT 1`

const exactPaidStoreWalletRereadQueryV1 = `SELECT
  store_wallet.store_id,
  store_wallet.wallet_id,
  store_wallet.status,
  store_wallet.created_at
FROM wallet.store_wallets AS store_wallet
WHERE store_wallet.store_id = $1
  AND store_wallet.wallet_id = $2
ORDER BY store_wallet.store_id, store_wallet.wallet_id`

const exactPaidStoreRereadQueryV1 = `SELECT
  store_record.id,
  store_record.merchant_id,
  store_record.store_no,
  store_record.name,
  store_record.domain,
  store_record.status,
  store_record.success_url,
  store_record.cancel_url,
  store_record.logo_url,
  store_record.default_pricing_currency_id,
  store_record.matching_mode,
  store_record.invoice_ttl_seconds,
  store_record.late_payment_window_seconds,
  store_record.markup_bps,
  store_record.checkout_settings,
  store_record.created_at,
  store_record.updated_at,
  store_record.version
FROM merchant.stores AS store_record
WHERE store_record.id = $1
ORDER BY store_record.id`

const exactPaidMerchantRereadQueryV1 = `SELECT
  merchant_record.id,
  merchant_record.merchant_no,
  merchant_record.name,
  merchant_record.status,
  merchant_record.timezone,
  merchant_record.default_pricing_currency_id,
  merchant_record.default_markup_bps,
  merchant_record.created_at,
  merchant_record.updated_at,
  merchant_record.version
FROM merchant.merchants AS merchant_record
WHERE merchant_record.id = $1
ORDER BY merchant_record.id`

const exactPaidPaymentIntentRereadQueryV1 = `SELECT
  intent_state.id,
  intent_state.payment_id,
  intent_state.merchant_id,
  intent_state.store_id,
  intent_state.external_order_id,
  intent_state.pricing_currency_id,
  intent_state.pricing_currency_code,
  intent_state.pricing_amount,
  intent_state.description,
  intent_state.return_url,
  intent_state.metadata,
  intent_state.current_invoice_id,
  intent_state.invoice_attempt_count,
  intent_state.request_fingerprint,
  intent_state.created_at,
  intent_state.updated_at,
  intent_state.webhook_endpoint_id
FROM payments.payment_intents AS intent_state
WHERE intent_state.id = $1
ORDER BY intent_state.id`

const exactPaidInvoiceRereadQueryV1 = `SELECT
  invoice_state.id,
  invoice_state.invoice_no,
  invoice_state.payment_intent_id,
  invoice_state.attempt_no,
  invoice_state.supersedes_invoice_id,
  invoice_state.reissue_reason,
  invoice_state.merchant_id,
  invoice_state.store_id,
  invoice_state.wallet_id,
  invoice_state.chain_asset_id,
  invoice_state.network,
  invoice_state.asset,
  invoice_state.token_contract,
  invoice_state.asset_decimals,
  invoice_state.base_payment_amount,
  invoice_state.expected_payment_amount,
  invoice_state.received_payment_amount,
  invoice_state.confirmed_payment_amount,
  invoice_state.base_amount_atomic,
  invoice_state.expected_amount_atomic,
  invoice_state.received_amount_atomic,
  invoice_state.confirmed_amount_atomic,
  invoice_state.payment_address,
  invoice_state.payment_address_canonical,
  invoice_state.exchange_rate_quote_id,
  invoice_state.exchange_rate,
  invoice_state.rate_source,
  invoice_state.quote_valid_until_at_creation,
  invoice_state.status,
  invoice_state.funding_outcome,
  invoice_state.review_required,
  invoice_state.invoice_version,
  invoice_state.checkout_token_hash,
  invoice_state.checkout_token_ciphertext,
  invoice_state.checkout_token_nonce,
  invoice_state.checkout_token_key_version,
  invoice_state.client_ip,
  invoice_state.metadata_snapshot,
  invoice_state.created_at,
  invoice_state.detected_at,
  invoice_state.paid_at,
  invoice_state.expires_at,
  invoice_state.expired_at,
  invoice_state.cancelled_at,
  invoice_state.matching_until,
  invoice_state.reuse_after,
  invoice_state.updated_at
FROM payments.invoices AS invoice_state
WHERE invoice_state.id = $1
ORDER BY invoice_state.id`

const exactPaidReservationRereadQueryV1 = `SELECT
  reservation_state.id,
  reservation_state.invoice_id,
  reservation_state.store_id,
  reservation_state.wallet_id,
  reservation_state.chain_asset_id,
  reservation_state.base_amount_atomic,
  reservation_state.expected_amount_atomic,
  reservation_state.base_bucket_id,
  reservation_state.suffix_config_version,
  reservation_state.suffix_units,
  reservation_state.suffix_scale,
  reservation_state.reserved_at,
  reservation_state.expires_at,
  reservation_state.reuse_after,
  reservation_state.released_at,
  reservation_state.release_reason
FROM payments.invoice_amount_reservations AS reservation_state
WHERE reservation_state.id = $1
ORDER BY reservation_state.id`

const exactPaidSuffixPolicyRereadQueryV1 = `SELECT
  suffix_policy.id,
  suffix_policy.store_id,
  suffix_policy.chain_asset_id,
  suffix_policy.config_version,
  suffix_policy.suffix_min_atomic,
  suffix_policy.suffix_max_atomic,
  suffix_policy.suffix_step_atomic,
  suffix_policy.soft_limit,
  suffix_policy.hard_limit,
  suffix_policy.status,
  suffix_policy.created_at,
  suffix_policy.updated_at
FROM payments.store_amount_suffix_policies AS suffix_policy
WHERE suffix_policy.store_id = $1
  AND suffix_policy.chain_asset_id = $2
  AND suffix_policy.config_version = $3
ORDER BY suffix_policy.id`

const exactPaidExistingAllocationsRereadQueryV1 = `SELECT
  allocation_state.id,
  allocation_state.invoice_id,
  allocation_state.blockchain_transaction_id,
  allocation_state.allocated_amount_atomic,
  allocation_state.match_method,
  allocation_state.status,
  allocation_state.created_at,
  allocation_state.updated_at,
  allocation_state.finality_decision_id,
  allocation_state.reservation_id,
  allocation_state.discovery_batch_id,
  allocation_state.wallet_compliance_check_id,
  allocation_state.match_contract_version,
  allocation_state.match_evidence_sha256,
  allocation_state.confirmed_at,
  allocation_state.allocation_sequence,
  allocation_state.eligibility_class,
  allocation_state.idempotency_key_sha256,
  allocation_state.cumulative_evidence_sha256,
  allocation_state.discovery_evidence_contract_version,
  allocation_state.discovery_provenance_transaction_id,
  allocation_state.discovery_aggregation_id,
  allocation_state.discovery_promotion_id,
  allocation_state.activation_attestation_id
FROM payments.payment_allocations AS allocation_state
WHERE allocation_state.invoice_id = $1
ORDER BY allocation_state.allocation_sequence NULLS FIRST,
  allocation_state.id`

const exactPaidActiveDeliveryAttemptsRereadQueryV1 = `SELECT
  attempt_state.id,
  attempt_state.delivery_id,
  attempt_state.attempt_no,
  attempt_state.lease_generation,
  attempt_state.lease_owner,
  attempt_state.request_timestamp,
  attempt_state.protocol_signature_version,
  attempt_state.secret_version,
  attempt_state.started_at,
  attempt_state.lease_expires_at,
  attempt_state.completed_at,
  attempt_state.duration_ms,
  attempt_state.outcome,
  attempt_state.resolved_ip,
  attempt_state.remote_ip,
  attempt_state.response_status,
  attempt_state.response_body_digest,
  attempt_state.response_body_truncated,
  attempt_state.error_code,
  attempt_state.next_retry_at
FROM webhook.delivery_attempts AS attempt_state
JOIN webhook.deliveries AS delivery_scope
  ON delivery_scope.id = attempt_state.delivery_id
JOIN webhook.events AS event_scope
  ON event_scope.id = delivery_scope.webhook_event_id
WHERE event_scope.invoice_id = $1
  AND event_scope.event_type = 'payment.paid'
  AND attempt_state.outcome = 'IN_PROGRESS'
ORDER BY attempt_state.id`

const exactPaidDeliveriesRereadQueryV1 = `SELECT
  delivery_state.id,
  delivery_state.delivery_id,
  delivery_state.webhook_event_id,
  delivery_state.endpoint_id,
  delivery_state.endpoint_config_version,
  delivery_state.secret_version,
  delivery_state.callback_url_snapshot,
  delivery_state.status,
  delivery_state.attempt_count,
  delivery_state.next_attempt_at,
  delivery_state.lease_owner,
  delivery_state.lease_generation,
  delivery_state.locked_until,
  delivery_state.last_error_code,
  delivery_state.last_http_status,
  delivery_state.delivered_at,
  delivery_state.created_at,
  delivery_state.updated_at
FROM webhook.deliveries AS delivery_state
JOIN webhook.events AS event_scope
  ON event_scope.id = delivery_state.webhook_event_id
WHERE event_scope.invoice_id = $1
  AND event_scope.event_type = 'payment.paid'
ORDER BY delivery_state.id`

const exactPaidUnpublishedOutboxRereadQueryV1 = `SELECT
  outbox_state.id,
  outbox_state.event_id,
  outbox_state.aggregate_type,
  outbox_state.aggregate_id,
  outbox_state.aggregate_version,
  outbox_state.event_type,
  outbox_state.payload,
  outbox_state.state,
  outbox_state.attempt_count,
  outbox_state.available_at,
  outbox_state.locked_by,
  outbox_state.locked_until,
  outbox_state.last_error_code,
  outbox_state.published_at,
  outbox_state.created_at
FROM infra.outbox_events AS outbox_state
WHERE outbox_state.aggregate_type = 'INVOICE'
  AND outbox_state.aggregate_id = $1
  AND outbox_state.event_type = 'payment.paid'
  AND outbox_state.state <> 'PUBLISHED'
ORDER BY outbox_state.id`

const exactPaidFulfillmentHoldRereadQueryV1 = `SELECT
  hold_state.id,
  hold_state.ack_id,
  hold_state.invoice_id,
  hold_state.merchant_id,
  hold_state.store_id,
  hold_state.webhook_event_id,
  hold_state.webhook_delivery_id,
  hold_state.event_id,
  hold_state.delivery_id,
  hold_state.invoice_version,
  hold_state.state,
  hold_state.ack_deadline,
  hold_state.acknowledged_at,
  hold_state.manual_review_at,
  hold_state.acknowledged_by_api_key_id,
  hold_state.processing_result,
  hold_state.merchant_order_status,
  hold_state.idempotency_key_hash,
  hold_state.request_fingerprint,
  hold_state.version,
  hold_state.created_at,
  hold_state.updated_at
FROM fulfillment.holds AS hold_state
WHERE hold_state.invoice_id = $1
ORDER BY hold_state.id`

const exactPaidTargetInvoiceHistoryRereadQueryV1 = `SELECT
  history_state.id,
  history_state.invoice_id,
  history_state.from_status,
  history_state.to_status,
  history_state.invoice_version,
  history_state.cause_type,
  history_state.cause_id,
  history_state.actor_type,
  history_state.actor_user_id,
  history_state.reason_code,
  history_state.reason,
  history_state.snapshot,
  history_state.created_at
FROM payments.invoice_status_history AS history_state
WHERE history_state.invoice_id = $1
  AND history_state.invoice_version IN ($2, $3, $4)
ORDER BY history_state.invoice_version,
  history_state.id`

const exactPaidTargetLogicalOutboxRereadQueryV1 = `SELECT
  outbox_state.id,
  outbox_state.event_id,
  outbox_state.aggregate_type,
  outbox_state.aggregate_id,
  outbox_state.aggregate_version,
  outbox_state.event_type,
  outbox_state.payload,
  outbox_state.state,
  outbox_state.attempt_count,
  outbox_state.available_at,
  outbox_state.locked_by,
  outbox_state.locked_until,
  outbox_state.last_error_code,
  outbox_state.published_at,
  outbox_state.created_at
FROM infra.outbox_events AS outbox_state
WHERE outbox_state.aggregate_type = 'INVOICE'
  AND outbox_state.aggregate_id = $1
  AND outbox_state.aggregate_version IN ($2, $3, $4)
ORDER BY outbox_state.aggregate_version,
  outbox_state.event_type,
  outbox_state.id`
