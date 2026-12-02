package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57MoneyHeadDerivesKeysAndFreezesFirstLockFamilyV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_money_head_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_pre_read_v28_exact_paid_money_locator_v1(",
		"_lock_v28_exact_paid_money_head_v1(",
		"current_setting('transaction_isolation') <> 'serializable'",
		"invoice_state.invoice_version = p_expected_invoice_version",
		"transaction_state.match_status = 'UNMATCHED'",
		"pg_advisory_xact_lock(",
		"'w2cpay-v28-exact:'",
		"pg_advisory_xact_lock_shared(",
		"'w2cpay-v28-discovery-conflict:'",
		"FROM chain.chain_assets AS asset_state",
		"FOR SHARE OF asset_state",
		"FROM chain.blockchain_transactions AS transaction_state",
		"FOR UPDATE OF transaction_state",
		"FROM chain.chain_finality_policies AS policy_state",
		"FOR SHARE OF policy_state",
		"FROM chain.chain_finality_decisions AS decision_state",
		"FOR UPDATE OF decision_state",
		"decision_row.agreed_event_fingerprint_sha256 <>\n      transaction_row.discovery_event_fingerprint_sha256",
		"REVOKE ALL ON FUNCTION",
		"FROM PUBLIC;",
		"SET LOCAL ROLE w2cpay_fa_workflow_owner",
		"SECURITY DEFINER",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 money-head source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1",
		"GRANT EXECUTE",
		"GRANT USAGE",
		"INSERT INTO",
		"UPDATE payments.",
		"UPDATE chain.",
		"DELETE FROM",
		"clock_timestamp",
		"statement_timestamp",
		"infra.uuid_v7",
		"gen_random_uuid",
		"ON CONFLICT",
		"fiat_",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 money-head source acquired forbidden surface %q", forbidden)
		}
	}

	ordered := []string{
		"FROM chain.chain_assets AS asset_state",
		"FROM chain.blockchain_transactions AS transaction_state\n  WHERE transaction_state.id = locator.blockchain_transaction_id",
		"FROM chain.chain_finality_policies AS policy_state",
		"FROM chain.chain_finality_decisions AS decision_state\n  WHERE decision_state.id = locator.finality_decision_id",
	}
	position := -1
	for _, marker := range ordered {
		next := strings.Index(text, marker)
		if next <= position {
			t.Fatalf("Schema57 money-head lock order drifted at %q", marker)
		}
		position = next
	}
}
