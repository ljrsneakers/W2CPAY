package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57InvoiceProjectionDerivesLockedBeforeAndPaidOwnerOnlyV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_invoice_projection_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_v28_exact_paid_invoice_pair_v1(",
		"FOR stage IN 1..2 LOOP",
		"W2CPAY_V28_EXACT_PAID_INVOICE_BEFORE_V1",
		"W2CPAY_V28_EXACT_PAID_INVOICE_PAID_V1",
		"snapshot_invoice_version := p_before_invoice_version + 3",
		"snapshot_detected_at := p_owner_time",
		"snapshot_paid_at := p_owner_time",
		"snapshot_updated_at := p_owner_time",
		"snapshot_received_payment_amount := p_expected_payment_amount",
		"snapshot_received_amount_atomic := p_expected_amount_atomic",
		"p_before_status NOT IN ('PENDING', 'EXPIRED')",
		"_v28_exact_paid_valid_tron_address_v1(",
		"RAISE EXCEPTION 'invalid V28 exact-paid Invoice pair projection'",
		"SET LOCAL ROLE w2cpay_fa_workflow_owner",
		"SECURITY DEFINER",
		"FROM PUBLIC,",
		admissionLoginRoleV1,
		fenceConsumptionLoginV1,
		exactPaidWorkflowLoginV1,
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 Invoice source lost %q", required)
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
		"fiat_",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 Invoice source acquired forbidden surface %q", forbidden)
		}
	}
}
