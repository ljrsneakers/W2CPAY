package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema56IntentCoreTypesStayOwnerScopedV1(t *testing.T) {
	text := schema56AuthoritySQLSourceV1(t, "schema56_intent_core_types_v1.sql")
	for _, required := range []string{
		"CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.identifier_v2",
		"CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.digest64_v2",
		"CREATE DOMAIN w2cpay_finality_anchor_witness_intent_pg_v2.nonzero_digest64_v2",
		"SET LOCAL ROLE w2cpay_fa_intent_owner",
		"REVOKE ALL ON DOMAIN",
		"TO w2cpay_fa_workflow_owner",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 intent core types lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"CREATE ROLE", "PASSWORD", "INSERT INTO", "CREATE TABLE", "GRANT EXECUTE",
		admissionLoginRoleV1, fenceConsumptionLoginV1, exactPaidWorkflowLoginV1,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 intent core types acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema56IntentAuthorityRelationsProtectFinalDurableABIAndPermanentFactsV1(t *testing.T) {
	text := schema56AuthoritySQLSourceV1(t, "schema56_intent_authority_relations_v1.sql")
	for _, required := range []string{
		"CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.runtime_bindings",
		"CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations",
		"CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests",
		"CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots",
		"CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations",
		"CREATE TABLE w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents",
		"observed_record_raw bytea",
		"observed_record_sha256 text",
		"CONSTRAINT durable_intents_observed_record_v2 CHECK",
		"UNIQUE (intent_id, effect_id)",
		"UNIQUE (intent_id, effect_id, principal_id, idempotency_key)",
		"_durable_intent_pin_guard_v2()",
		"w2cpay.witness_admission_pin_v2",
		"_policy_revision_v2()",
		"NEW.current_policy_revision IS DISTINCT FROM OLD.current_policy_revision + 1",
		"_effect_revocation_v2()",
		"w2cpay.witness_intent_pg_v2_effect_update",
		"BEFORE UPDATE OR DELETE",
		"BEFORE TRUNCATE",
		"SET LOCAL ROLE w2cpay_fa_intent_owner",
		"REVOKE ALL ON TABLE",
		"REVOKE ALL ON FUNCTION",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 intent authority relations lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1", "CREATE ROLE", "PASSWORD",
		"INSERT INTO", "GRANT SELECT", "GRANT INSERT", "GRANT UPDATE",
		"GRANT DELETE", "GRANT EXECUTE", "CREATE OR REPLACE FUNCTION",
		admissionLoginRoleV1, fenceConsumptionLoginV1, exactPaidWorkflowLoginV1,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 intent authority relations acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema56IntentOwnerEntriesExposeOnlyOwnerToOwnerABI_V1(t *testing.T) {
	text := schema56AuthoritySQLSourceV1(t, "schema56_intent_owner_entries_v1.sql")
	for _, required := range []string{
		"revoke_effect_authorization_v2(",
		"_lock_creation_v2(",
		"_lock_admission_consumption_rows_v2(",
		"_pin_observed_record_v2(",
		"_v28_exact_paid_owner_source_v1(",
		"_admission_authority_source_v2(",
		"_dispatch_authority_source_v2(",
		"FOR UPDATE OF e, d",
		"FOR SHARE OF r, e, d",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog",
		"TO w2cpay_fa_admission_owner",
		"TO w2cpay_fa_workflow_owner",
		"FROM PUBLIC",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 Intent owner entries lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"CREATE ROLE", "PASSWORD", "INSERT INTO", "GRANT SELECT",
		"CREATE OR REPLACE FUNCTION", "begin_creation_v2", "runtime_a",
		admissionLoginRoleV1, fenceConsumptionLoginV1, exactPaidWorkflowLoginV1,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 Intent owner entries acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema56DispatchOwnerEntriesExposeOnlyCurrentEndpointProjectionV1(t *testing.T) {
	text := schema56AuthoritySQLSourceV1(t, "schema56_dispatch_owner_entries_v1.sql")
	for _, required := range []string{
		"_v28_exact_paid_current_endpoint_source_v1(",
		"_dispatch_authority_source_v2(",
		"FOR SHARE",
		"MESSAGE = 'current endpoint material conflict'",
		"_certificate_chain_size_ok_v2(",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog",
		"TO w2cpay_fa_fence_owner, w2cpay_fa_workflow_owner",
		"FROM PUBLIC",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 Dispatch owner entries lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"CREATE ROLE", "PASSWORD", "INSERT INTO", "UPDATE ", "DELETE FROM",
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE",
		"CREATE OR REPLACE FUNCTION", "SET ROLE", admissionLoginRoleV1,
		fenceConsumptionLoginV1, exactPaidWorkflowLoginV1,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 Dispatch owner entries acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema56AdmissionOwnerEntriesExposeOnlyAtomicOwnerABI_V1(t *testing.T) {
	text := schema56AuthoritySQLSourceV1(t, "schema56_admission_owner_entries_v1.sql")
	for _, required := range []string{
		"_v28_exact_paid_carrier_source_v1(",
		"_v28_exact_paid_stored_consumption_source_v1(",
		"_load_exact_stored_consumption_v2(",
		"_consume_verified_v2(",
		"FOR UPDATE OF c",
		"FOR SHARE OF j, t, s, o",
		"existing_count IS DISTINCT FROM 4",
		"MESSAGE = 'admission replay conflict'",
		"MESSAGE = 'admission authority mismatch'",
		"MESSAGE = 'admission raw digest mismatch'",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog",
		"TO w2cpay_fa_workflow_owner",
		"FROM PUBLIC",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 Admission owner entries lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"CREATE ROLE", "PASSWORD", "GRANT SELECT", "GRANT INSERT",
		"GRANT UPDATE", "GRANT DELETE", "CREATE OR REPLACE FUNCTION",
		"SET ROLE", admissionLoginRoleV1, fenceConsumptionLoginV1,
		exactPaidWorkflowLoginV1,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 Admission owner entries acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema56DispatchAuthorityRelationsProtectMaterialAndFinalRotationABI_V1(t *testing.T) {
	text := schema56AuthoritySQLSourceV1(t, "schema56_dispatch_authority_relations_v1.sql")
	for _, required := range []string{
		"CREATE DOMAIN w2cpay_finality_anchor_witness_dispatch_pg_v2.credential_locator_v2",
		"w2cpay_finality_anchor_witness_dispatch_pg_v2._certificate_chain_size_ok_v2(",
		"CREATE TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings",
		"CREATE TABLE w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials",
		"client_credential_generations (",
		"current_client_spki_mappings (",
		"_protected_mapping_rotation_v2()",
		"w2cpay.witness_credential_rotation_pg_v2",
		"NEW.mapping_generation <= OLD.mapping_generation",
		"protected_current_client_spki_mappings",
		"BEFORE UPDATE OR DELETE",
		"BEFORE TRUNCATE",
		"SET LOCAL ROLE w2cpay_fa_dispatch_owner",
		"TO w2cpay_fa_dispatch_owner",
		"REVOKE ALL ON DOMAIN",
		"REVOKE ALL ON TABLE",
		"REVOKE ALL ON FUNCTION",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 dispatch authority relations lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1", "CREATE ROLE", "PASSWORD",
		"INSERT INTO", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE",
		"CREATE OR REPLACE FUNCTION", "begin_current_endpoint_dispatch_v2",
		admissionLoginRoleV1, fenceConsumptionLoginV1, exactPaidWorkflowLoginV1,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 dispatch authority relations acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema56FenceAuthorityRelationsProtectFinalConsumptionTransitionABI_V1(t *testing.T) {
	text := schema56AuthoritySQLSourceV1(t, "schema56_fence_authority_relations_v1.sql")
	for _, required := range []string{
		"fence_runtime_bindings (",
		"CREATE TABLE w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences",
		"phase text NOT NULL CHECK (phase IN ('ARMED', 'CONSUMED'))",
		"_protected_fence_transition_v2()",
		"w2cpay.witness_dispatch_fence_pg_v2_consume",
		"OLD.phase IS DISTINCT FROM 'ARMED'",
		"NEW.phase IS DISTINCT FROM 'CONSUMED'",
		"pg_catalog.to_jsonb(NEW)",
		"protected_dispatch_fence_transition",
		"BEFORE UPDATE OR DELETE",
		"BEFORE TRUNCATE",
		"SET LOCAL ROLE w2cpay_fa_fence_owner",
		"TO w2cpay_fa_fence_owner",
		"REVOKE ALL ON TABLE",
		"REVOKE ALL ON FUNCTION",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 fence authority relations lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1", "CREATE ROLE", "PASSWORD",
		"INSERT INTO", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE",
		"CREATE OR REPLACE FUNCTION", "consume_armed_fence_v2",
		admissionLoginRoleV1, fenceConsumptionLoginV1, exactPaidWorkflowLoginV1,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 fence authority relations acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema56FenceOwnerEntriesExposeOnlyProtectedOwnerABI_V1(t *testing.T) {
	text := schema56AuthoritySQLSourceV1(t, "schema56_fence_owner_entries_v1.sql")
	for _, required := range []string{
		"_v28_exact_paid_fence_source_v1(",
		"_consume_armed_fence_v2(",
		"_insert_or_load_armed_fence_v2(",
		"MESSAGE = 'armed fence association conflict'",
		"_load_exact_stored_consumption_v2(",
		"FOR UPDATE OF f",
		"MESSAGE = 'consumed fence replay conflict'",
		"MESSAGE = 'consumed fence document mismatch'",
		"w2cpay.witness_dispatch_fence_pg_v2_consume",
		"WHERE armed_fence_sha256 = fence.armed_fence_sha256 AND phase = 'ARMED'",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog",
		"TO w2cpay_fa_fence_owner",
		"TO w2cpay_fa_workflow_owner",
		"FROM PUBLIC",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 Fence owner entries lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"CREATE ROLE", "PASSWORD", "GRANT SELECT", "GRANT INSERT",
		"GRANT UPDATE", "GRANT DELETE", "CREATE OR REPLACE FUNCTION",
		"SET ROLE", admissionLoginRoleV1, fenceConsumptionLoginV1,
		exactPaidWorkflowLoginV1,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 Fence owner entries acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema56AdmissionAuthorityRelationsBindOneImmutableConsumptionChainV1(t *testing.T) {
	text := schema56AuthoritySQLSourceV1(t, "schema56_admission_authority_relations_v1.sql")
	for _, required := range []string{
		"CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings",
		"CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals",
		"effect_consumption_tombstones (",
		"state_transition_associations (",
		"CREATE TABLE w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox",
		"effect_consumer_authorities (",
		"stored_consumption_snapshot_v2 AS (",
		"FOREIGN KEY (intent_id, effect_id, principal_id, idempotency_key)",
		"FOREIGN KEY (intent_id, effect_id, record_sha256, outcome_sha256)",
		"FOREIGN KEY (intent_id, before_state_sha256, after_state_sha256, record_sha256)",
		"_deny_fact_change_v2()",
		"BEFORE UPDATE OR DELETE",
		"BEFORE TRUNCATE",
		"SET LOCAL ROLE w2cpay_fa_admission_owner",
		"TO w2cpay_fa_admission_owner",
		"REVOKE ALL ON TABLE",
		"REVOKE ALL ON TYPE",
		"REVOKE ALL ON FUNCTION",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 admission authority relations lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1", "CREATE ROLE", "PASSWORD",
		"INSERT INTO", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE",
		"CREATE OR REPLACE FUNCTION", "admit_consumption_v2",
		admissionLoginRoleV1, fenceConsumptionLoginV1, exactPaidWorkflowLoginV1,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 admission authority relations acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema56WorkflowRelationsProtectReceiptAndAckFactsV1(t *testing.T) {
	text := schema56AuthoritySQLSourceV1(t, "schema56_workflow_authority_relations_v1.sql")
	for _, required := range []string{
		"CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings",
		"CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections",
		"CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts",
		"CREATE TABLE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks",
		"UNIQUE (effect_id, receipt_sha256)",
		"FOREIGN KEY (effect_id, receipt_sha256)",
		"public.digest(receipt_raw, 'sha256')",
		"_deny_permanent_fact_change_v1()",
		"BEFORE UPDATE OR DELETE",
		"BEFORE TRUNCATE",
		"SET LOCAL ROLE w2cpay_fa_workflow_owner",
		"REVOKE ALL ON TABLE",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema56 workflow relations lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1", "GRANT SELECT", "GRANT INSERT",
		"GRANT UPDATE", "GRANT DELETE", "runtime_a", "CREATE OR REPLACE FUNCTION",
		admissionLoginRoleV1, fenceConsumptionLoginV1, exactPaidWorkflowLoginV1,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema56 workflow relations acquired forbidden surface %q", forbidden)
		}
	}
}

func schema56AuthoritySQLSourceV1(t *testing.T, name string) string {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(root, "internal", "finalityauthoritysql", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
