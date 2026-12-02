package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57ReceiptDerivesCanonicalPermanentEvidenceOwnerOnlyV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_receipt_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_v28_exact_paid_receipt_v1(",
		"w2cpay.finality-anchor-witness-v28-exact-paid-receipt.v1",
		"apply-v28-exact-paid-v1",
		"p_previous_invoice_version + 1",
		"p_previous_invoice_version + 2",
		"p_previous_invoice_version + 3",
		"p_owner_time + INTERVAL '24 hours'",
		"YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"",
		"pg_catalog.convert_to(canonical_json, 'UTF8')",
		"RAISE EXCEPTION 'invalid V28 exact-paid receipt projection'",
		"SET LOCAL ROLE w2cpay_fa_workflow_owner",
		"SECURITY DEFINER",
		"FROM PUBLIC,",
		admissionLoginRoleV1,
		fenceConsumptionLoginV1,
		exactPaidWorkflowLoginV1,
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 receipt source lost %q", required)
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
			t.Fatalf("Schema57 receipt source acquired forbidden surface %q", forbidden)
		}
	}
}
