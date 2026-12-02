package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57FacadeIsSoleTwoTextAtomicBoundaryV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_facade_v1.sql"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"apply_or_resolve_v28_exact_paid_v1(\n  claimed_business_root text,\n  claimed_effect_id text",
		"RETURNS TABLE(\n  status text,\n  receipt_raw bytea,\n  commit_required boolean",
		"_assert_v28_exact_paid_runtime_v1",
		"_load_v28_exact_paid_replay_v1",
		"_lock_v28_exact_paid_authority_v1",
		"_v28_exact_paid_authority_locator_v1",
		"_apply_v28_exact_paid_money_v1",
		"_v28_exact_paid_receipt_v1",
		"INSERT INTO w2cpay_finality_anchor_witness_workflow_authority_pg_v2\n    .workflow_effect_receipts",
		"_v28_exact_paid_consumer_ack_v1",
		".consumer_outbox_acks",
		"SET CONSTRAINTS ALL IMMEDIATE",
		"RETURN QUERY SELECT 'APPLIED_EXACT'::text, replay.receipt_raw, true",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog",
		"Deliberately no runtime grant",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 facade source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"clock_timestamp(", "statement_timestamp(", "ON CONFLICT",
		"COMMIT;", "ROLLBACK;", "TO w2cpay_fa_exact_paid_workflow_login",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 facade acquired forbidden surface %q", forbidden)
		}
	}
}
