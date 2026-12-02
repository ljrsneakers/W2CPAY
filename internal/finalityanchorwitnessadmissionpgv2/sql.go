package finalityanchorwitnessadmissionpgv2

const beginAdmissionSQLV2 = "select " + CandidateSchemaV2 + ".begin_admission_v2($1,$2,$3,$4,$5)"

const loadSnapshotSQLV2 = "select durable_intent_sha256,intent_id,effect_id,principal_id,state_namespace," +
	"operation,idempotency_key,canonical_intent_raw,canonical_request_raw,mutation_request_sha256," +
	"observed_record_raw,observed_record_sha256,endpoint_manifest_sha256,endpoint_policy_sha256,policy_revision," +
	"principal_binding_sha256,authorization_generation,minimum_anchor_trust_sequence," +
	"minimum_state_sequence,trust_raw,trust_pin,state_raw from " + CandidateSchemaV2 +
	".load_admission_snapshot_v2($1,$2,$3,$4)"

const protectedNowSQLV2 = "select clock_timestamp()"

const consumeVerifiedSQLV2 = "select admitted_at,outcome_sha256 from " + CandidateSchemaV2 +
	"._consume_verified_with_state_v2($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)"

const beginConsumptionResolutionSQLV2 = "select " + CandidateSchemaV2 +
	".begin_consumption_resolution_v2($1,$2,$3,$4,$5)"

const loadConsumptionIntentSQLV2 = "select durable_intent_sha256,intent_id,effect_id,principal_id," +
	"state_namespace,operation,idempotency_key,canonical_intent_raw,canonical_request_raw," +
	"mutation_request_sha256,observed_record_raw,observed_record_sha256,phase," +
	"endpoint_policy_sha256,policy_revision from " + CandidateSchemaV2 +
	".load_consumption_intent_v2($1,$2,$3,$4)"

const loadConsumptionResolutionSQLV2 = "select * from " + CandidateSchemaV2 +
	".load_exact_consumption_resolution_v2($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)"
