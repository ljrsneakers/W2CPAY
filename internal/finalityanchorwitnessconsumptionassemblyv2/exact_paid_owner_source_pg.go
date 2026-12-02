package finalityanchorwitnessconsumptionassemblyv2

const exactPaidOwnerSourceQueryV1 = `SELECT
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
ORDER BY e.effect_id
FOR UPDATE OF e, d`

const exactPaidCarrierQueryV1 = `SELECT
  effect_id,
  intent_id,
  outbox_id,
  payload_raw,
  payload_sha256
FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
WHERE effect_id = $1
ORDER BY effect_id
FOR UPDATE`

type exactPaidOwnerSourceRowScannerV1 interface {
	Scan(...any) error
}

// scanExactPaidOwnerSourceRawV1 fixes the production PostgreSQL row ABI. It
// performs no classification or projection and returns the scan error intact.
func scanExactPaidOwnerSourceRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidOwnerSourceRawV1, error) {
	var value exactPaidOwnerSourceRawV1
	err := row.Scan(
		&value.effectID,
		&value.effectIntentID,
		&value.effectPrincipalID,
		&value.effectStateNamespace,
		&value.effectOperation,
		&value.effectIdempotencyKey,
		&value.effectMutationRequestSHA256,
		&value.effectCanonicalRequestRaw,
		&value.effectPolicyRevision,
		&value.effectEndpointManifestSHA,
		&value.mechanicsOperationID,
		&value.mechanicsTargetAggregateID,
		&value.mechanicsExpectedVersion,
		&value.mechanicsExpectedStateSHA,
		&value.mechanicsNextVersion,
		&value.mechanicsNextStateSHA,
		&value.effectActive,
		&value.durableIntentID,
		&value.durableEffectID,
		&value.durablePrincipalID,
		&value.durableStateNamespace,
		&value.durableOperation,
		&value.durableIdempotencyKey,
		&value.durableMutationRequestSHA,
		&value.durableCanonicalRequestRaw,
		&value.durableEndpointManifestSHA,
		&value.durablePolicyRevision,
		&value.durablePhase,
		&value.durableCanonicalSHA256,
		&value.durableCanonicalRaw,
		&value.durableCreatedAt,
	)
	return value, err
}

func scanExactPaidCarrierRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidOwnerCarrierRowV1, error) {
	var value exactPaidOwnerCarrierRowV1
	err := row.Scan(
		&value.effectID,
		&value.intentID,
		&value.outboxID,
		&value.payloadRaw,
		&value.payloadSHA256,
	)
	return value, err
}
