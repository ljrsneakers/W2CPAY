package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57HistoryProjectionIsDerivedOwnerOnlySetV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_history_projection_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_v28_exact_paid_history_set_v1(",
		"RETURNS TABLE(",
		"FOR stage IN 1..3 LOOP",
		"ARRAY['DETECTED', 'CONFIRMING', 'PAID']",
		"V28_FINALIZED_EXACT_DETECTED",
		"V28_FINALIZED_EXACT_CONFIRMING",
		"V28_FINALIZED_EXACT_PAID",
		"p_transaction_first_seen_at > p_invoice_expires_at",
		"pg_catalog.count(DISTINCT identity) = 9",
		"pg_catalog.count(DISTINCT identity) = 8",
		"p_discovery_batch_id = p_blockchain_transaction_id",
		"RAISE EXCEPTION 'invalid V28 exact-paid History projection'",
		"SET LOCAL ROLE w2cpay_fa_workflow_owner",
		"SECURITY DEFINER",
		"FROM PUBLIC,",
		admissionLoginRoleV1,
		fenceConsumptionLoginV1,
		exactPaidWorkflowLoginV1,
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 History source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1",
		"GRANT EXECUTE",
		"GRANT USAGE",
		"INSERT INTO",
		"UPDATE ",
		"DELETE FROM",
		"DROP ",
		"runtime_a",
		"CREATE OR REPLACE FUNCTION",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 History source acquired forbidden surface %q", forbidden)
		}
	}
}
