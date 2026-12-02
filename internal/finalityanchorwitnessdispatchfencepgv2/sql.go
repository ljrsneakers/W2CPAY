package finalityanchorwitnessdispatchfencepgv2

const endpointColumnsV2 = "durable_intent_sha256, intent_id, effect_id, principal_id, witness_namespace, operation, " +
	"idempotency_key, mutation_request_sha256, endpoint_manifest_sha256, policy_revision, " +
	"canonical_intent_raw, canonical_request_raw, " +
	"current_witness_policy_sha256, current_principal_binding_sha256, " +
	"https_authority, server_name, alpn, server_spki_sha256, " +
	"server_ca_bundle_sha256, server_ca_generation, client_principal_id, " +
	"client_certificate_spki_sha256, client_spki_mapping_generation, manifest_witness_namespace, " +
	"manifest_witness_policy_sha256, prepare_path, finalize_path, resolve_path, manifest_raw, " +
	"manifest_sha256, canonical_server_ca_bundle_raw, credential_locator, mapping_principal_id, " +
	"mapping_generation, mapping_client_spki_sha256, client_certificate_chain_der"

const armAuthorityColumnsV2 = "durable_intent_sha256, intent_id, effect_id, principal_id, witness_namespace, operation, " +
	"idempotency_key, mutation_request_sha256, endpoint_manifest_sha256, policy_revision, " +
	"canonical_intent_raw, canonical_request_raw, current_witness_policy_sha256, " +
	"current_principal_binding_sha256"

const loadArmAuthoritySQLV2 = "select " + armAuthorityColumnsV2 + " from " + CandidateSchemaV2 +
	".load_arm_authority_v2($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)"

const insertOrLoadArmedFenceSQLV2 = "select disposition, phase, armed_fence_raw, armed_fence_sha256 from " +
	CandidateSchemaV2 + ".insert_or_load_armed_fence_v2(" +
	"$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)"

const loadArmedEndpointSQLV2 = "select " + endpointColumnsV2 +
	", fence_phase, armed_fence_raw, armed_fence_sha256, " +
	"fence_principal_binding_sha256, fence_server_ca_generation, " +
	"fence_server_ca_bundle_sha256, fence_mapping_generation, fence_client_spki_sha256 from " + CandidateSchemaV2 +
	".begin_armed_current_endpoint_dispatch_v2(" +
	"$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)"

const configureArmTransactionSQLV2 = "select " +
	"set_config('lock_timeout','3s',true)," +
	"set_config('statement_timeout','4s',true)," +
	"set_config('idle_in_transaction_session_timeout','70s',true)," +
	"set_config('synchronous_commit','on',true)"

const configureArmedTransactionSQLV2 = "select " +
	"set_config('lock_timeout','3s',true)," +
	"set_config('statement_timeout','4s',true)," +
	"set_config('idle_in_transaction_session_timeout','70s',true)," +
	"set_config('synchronous_commit','on',true)"

const storedConsumptionColumnsV2 = "schema_name,intent_id,durable_intent_sha256,intent_sha256," +
	"effect_id,principal_id,state_namespace,operation,idempotency_key,mutation_request_sha256," +
	"endpoint_policy_sha256,policy_revision,record_raw,record_sha256,before_state_raw," +
	"before_state_sha256,after_state_raw,after_state_sha256,outbox_id,outbox_intent_id," +
	"outbox_effect_id,outbox_record_sha256,outbox_policy_revision,outbox_before_state_sha256," +
	"outbox_after_state_sha256,outbox_payload_raw,outbox_payload_sha256,verified_at,valid_through," +
	"admitted_at,outcome_sha256"

const loadExactStoredConsumptionSQLV2 = "select " + storedConsumptionColumnsV2 + " from " + CandidateSchemaV2 +
	".load_exact_stored_consumption_v2($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)"
const loadFenceForConsumptionSQLV2 = "select phase,armed_fence_raw,consumed_fence_raw from " + CandidateSchemaV2 +
	".load_fence_for_consumption_v2($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)"
const consumeArmedFenceSQLV2 = "select " + CandidateSchemaV2 +
	".consume_armed_fence_v2($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)"
const configureConsumptionTransactionSQLV2 = configureArmTransactionSQLV2
