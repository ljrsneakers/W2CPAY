package finalityanchorwitnessconsumptionassemblyv2

import "time"

const exactPaidAdmissionFenceQueryV1 = `SELECT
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
ORDER BY j.effect_id
FOR SHARE OF j, t, s, o
FOR UPDATE OF f`

type exactPaidAdmissionFenceRawV1 struct {
	journalIntentID              string
	journalDurableIntentSHA256   string
	journalLockedIntentSHA256    string
	journalEffectID              string
	journalPrincipalID           string
	journalStateNamespace        string
	journalOperation             string
	journalIdempotencyKey        string
	journalMutationRequestSHA256 string
	journalEndpointPolicySHA256  string
	journalPolicyRevision        int64
	journalRecordRaw             []byte
	journalRecordSHA256          string
	journalVerifiedAt            time.Time
	journalValidThrough          time.Time
	journalAdmittedAt            time.Time
	journalOutcomeSHA256         string
	tombstoneEffectID            string
	tombstoneIntentID            string
	tombstoneRecordSHA256        string
	tombstoneOutcomeSHA256       string
	transitionIntentID           string
	transitionStateNamespace     string
	transitionBeforeStateRaw     []byte
	transitionBeforeStateSHA256  string
	transitionAfterStateRaw      []byte
	transitionAfterStateSHA256   string
	transitionRecordSHA256       string
	outboxID                     string
	outboxIntentID               string
	outboxEffectID               string
	outboxRecordSHA256           string
	outboxPolicyRevision         int64
	outboxBeforeStateSHA256      string
	outboxAfterStateSHA256       string
	outboxPayloadRaw             []byte
	outboxPayloadSHA256          string
	fenceArmedSHA256             string
	fenceArmedRaw                []byte
	fenceSpecSHA256              string
	fenceSpecRaw                 []byte
	fencePhase                   string
	fenceDurableIntentSHA256     string
	fenceIntentID                string
	fenceEffectID                string
	fencePrincipalID             string
	fenceWitnessNamespace        string
	fenceOperation               string
	fenceIdempotencyKey          string
	fenceMutationRequestSHA256   string
	fenceEndpointManifestSHA256  string
	fencePolicyRevision          int64
	fenceCurrentPolicySHA256     string
	fencePrincipalBindingSHA256  string
	fenceServerCAGeneration      int64
	fenceServerCABundleSHA256    string
	fenceMappingGeneration       int64
	fenceClientSPKISHA256        string
	fenceConsumedRaw             []byte
	fenceConsumedSHA256          string
	fenceConsumedRecordSHA256    string
	fenceStoredOutcomeSHA256     string
	fenceArmedAt                 time.Time
	fenceConsumedAt              time.Time
}

func scanExactPaidAdmissionFenceRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidAdmissionFenceRawV1, error) {
	var value exactPaidAdmissionFenceRawV1
	err := row.Scan(
		&value.journalIntentID, &value.journalDurableIntentSHA256, &value.journalLockedIntentSHA256,
		&value.journalEffectID, &value.journalPrincipalID, &value.journalStateNamespace,
		&value.journalOperation, &value.journalIdempotencyKey, &value.journalMutationRequestSHA256,
		&value.journalEndpointPolicySHA256, &value.journalPolicyRevision, &value.journalRecordRaw,
		&value.journalRecordSHA256, &value.journalVerifiedAt, &value.journalValidThrough,
		&value.journalAdmittedAt, &value.journalOutcomeSHA256,
		&value.tombstoneEffectID, &value.tombstoneIntentID, &value.tombstoneRecordSHA256,
		&value.tombstoneOutcomeSHA256,
		&value.transitionIntentID, &value.transitionStateNamespace, &value.transitionBeforeStateRaw,
		&value.transitionBeforeStateSHA256, &value.transitionAfterStateRaw,
		&value.transitionAfterStateSHA256, &value.transitionRecordSHA256,
		&value.outboxID, &value.outboxIntentID, &value.outboxEffectID, &value.outboxRecordSHA256,
		&value.outboxPolicyRevision, &value.outboxBeforeStateSHA256, &value.outboxAfterStateSHA256,
		&value.outboxPayloadRaw, &value.outboxPayloadSHA256,
		&value.fenceArmedSHA256, &value.fenceArmedRaw, &value.fenceSpecSHA256, &value.fenceSpecRaw,
		&value.fencePhase, &value.fenceDurableIntentSHA256, &value.fenceIntentID, &value.fenceEffectID,
		&value.fencePrincipalID, &value.fenceWitnessNamespace, &value.fenceOperation,
		&value.fenceIdempotencyKey, &value.fenceMutationRequestSHA256,
		&value.fenceEndpointManifestSHA256, &value.fencePolicyRevision,
		&value.fenceCurrentPolicySHA256, &value.fencePrincipalBindingSHA256,
		&value.fenceServerCAGeneration, &value.fenceServerCABundleSHA256,
		&value.fenceMappingGeneration, &value.fenceClientSPKISHA256,
		&value.fenceConsumedRaw, &value.fenceConsumedSHA256, &value.fenceConsumedRecordSHA256,
		&value.fenceStoredOutcomeSHA256, &value.fenceArmedAt, &value.fenceConsumedAt,
	)
	return value, err
}
