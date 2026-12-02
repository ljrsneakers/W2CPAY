package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57TransactionStateAndConsumerAckAreOwnerDerivedV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_transaction_ack_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_v28_exact_paid_transaction_state_v1(",
		"_v28_exact_paid_consumer_ack_v1(",
		"p_before_match_status <> 'UNMATCHED'",
		"'ALLOCATED'::text",
		"p_transaction_status <> 'SUCCESS'",
		"p_confirmation_status <> 'CONFIRMED'",
		"p_finality_status <> 'SATISFIED'",
		"_v28_exact_paid_digest_v1(",
		"RAISE EXCEPTION 'invalid V28 exact-paid transaction state projection'",
		"RAISE EXCEPTION 'invalid V28 exact-paid consumer ACK projection'",
		"SET LOCAL ROLE w2cpay_fa_workflow_owner",
		"SECURITY DEFINER",
		"FROM PUBLIC,",
		admissionLoginRoleV1,
		fenceConsumptionLoginV1,
		exactPaidWorkflowLoginV1,
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 transaction/ACK source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1", "GRANT EXECUTE", "GRANT USAGE",
		"INSERT INTO", "UPDATE ", "DELETE FROM", "DROP ", "runtime_a",
		"CREATE OR REPLACE FUNCTION",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 transaction/ACK source acquired forbidden surface %q", forbidden)
		}
	}
}
