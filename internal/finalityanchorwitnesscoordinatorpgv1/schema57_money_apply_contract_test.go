package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57MoneyApplyIsOwnerOnlyOrderedAndClockClosedV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_money_apply_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_apply_v28_exact_paid_money_v1(",
		"current_user <> 'w2cpay_state_owner'",
		"transaction_isolation",
		"trg_invoice_create_fulfillment_hold",
		"legacy M34 paid-hold mutator remains enabled",
		"_ensure_v28_exact_paid_v3_legacy_projection_v1",
		"_decide_v28_exact_paid_post_lock_v1",
		"_generate_v28_exact_paid_owner_identities_v1",
		"INSERT INTO payments.payment_allocations",
		"UPDATE chain.blockchain_transactions",
		"INSERT INTO payments.invoice_status_history",
		"INSERT INTO infra.outbox_events",
		"INSERT INTO fulfillment.holds",
		"No default UUID/time and no conflict fallback",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog",
		"TO w2cpay_fa_workflow_owner",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 money apply source lost %q", required)
		}
	}

	ordered := []string{
		"-- 1. Allocation and transaction state.",
		"-- 2. DETECTED, History and Outbox.",
		"-- 3. CONFIRMING, History and Outbox.",
		"-- 4. PAID, History and Outbox.",
		"-- 5. Explicit pristine Hold.",
	}
	previous := -1
	for _, marker := range ordered {
		index := strings.Index(text, marker)
		if index <= previous {
			t.Fatalf("Schema57 money apply write order drifted at %q", marker)
		}
		previous = index
	}

	for _, forbidden := range []string{
		"clock_timestamp(",
		"statement_timestamp(",
		"ON CONFLICT",
		"COMMIT;",
		"ROLLBACK;",
		"TO w2cpay_fa_exact_paid_workflow_login",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 money apply acquired forbidden surface %q", forbidden)
		}
	}
}

func TestSchema57AllocationAssertionReplacesV2OnlyDeferredGateV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_allocation_assertion_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_assert_v28_exact_paid_allocation_v1()",
		"transaction_row.discovery_contract_version NOT IN (2, 3)",
		"chain.chain_discovery_transaction_provenance_v1",
		"provenance.activation_attribution = 'EXACT'",
		"aggregation.status = 'COMMITTED'",
		"promotion.status = 'PROMOTED'",
		"chain.chain_production_activation_revocations_v1",
		"chain.payment_fact_has_conflict_v1",
		"payments.compute_finalized_exact_match_evidence_v1",
		"exact-paid Allocation deletion is forbidden",
		"SECURITY DEFINER",
		"FROM PUBLIC,",
		"TO w2cpay_table_owner",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 Allocation assertion source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"clock_timestamp(",
		"statement_timestamp(",
		"ON CONFLICT",
		"COMMIT;",
		"ROLLBACK;",
		"TO w2cpay_fa_exact_paid_workflow_login",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 Allocation assertion acquired forbidden surface %q", forbidden)
		}
	}
}
