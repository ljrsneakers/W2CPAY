package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57CommerceContinuesFrozenOwnerLockOrderV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_commerce_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_lock_v28_exact_paid_commerce_v1(",
		"._lock_v28_exact_paid_observation_activation_v1(",
		"FROM wallet.wallets AS wallet_state",
		"FOR UPDATE OF wallet_state",
		"FROM wallet.wallet_compliance_checks AS compliance_check",
		"ORDER BY compliance_check.checked_at DESC, compliance_check.id DESC",
		"FOR SHARE OF compliance_check",
		"FROM wallet.store_wallets AS store_wallet",
		"FOR SHARE OF store_wallet",
		"FROM merchant.stores AS store_state",
		"FOR SHARE OF store_state",
		"FROM merchant.merchants AS merchant_state",
		"FOR SHARE OF merchant_state",
		"compliance_row.id <> authority.wallet_compliance_check_id",
		"store_wallet_row.status <> 'ACTIVE'",
		"REVOKE ALL ON FUNCTION",
		"FROM PUBLIC;",
		"SECURITY DEFINER",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 commerce source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1", "GRANT EXECUTE", "GRANT USAGE",
		"INSERT INTO", "UPDATE wallet.", "UPDATE merchant.", "DELETE FROM",
		"clock_timestamp", "statement_timestamp", "ON CONFLICT",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 commerce source acquired forbidden surface %q", forbidden)
		}
	}
	position := -1
	for _, marker := range []string{
		"._lock_v28_exact_paid_observation_activation_v1(",
		"FROM wallet.wallets AS wallet_state",
		"FROM wallet.wallet_compliance_checks AS compliance_check",
		"FROM wallet.store_wallets AS store_wallet",
		"FROM merchant.stores AS store_state",
		"FROM merchant.merchants AS merchant_state",
	} {
		next := strings.Index(text, marker)
		if next <= position {
			t.Fatalf("Schema57 commerce lock order drifted at %q", marker)
		}
		position = next
	}
}
