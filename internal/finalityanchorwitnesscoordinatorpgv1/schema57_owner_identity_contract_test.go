package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57OwnerIdentityBundleIsOneShotOwnerOnlyV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_owner_identity_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_generate_v28_exact_paid_owner_identities_v1(",
		"p_decision <> 'ELIGIBLE'",
		"pg_catalog.cardinality(p_occupied_ids) <> 8",
		"p_occupied_ids || generated_ids",
		"'^evt_[0-9a-f]{32}$'",
		"'^fack_[0-9a-f]{64}$'",
		"SECURITY DEFINER",
		"REVOKE ALL ON FUNCTION",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 owner identity source lost %q", required)
		}
	}
	if strings.Count(text, "pg_catalog.gen_random_uuid()") != 8 ||
		strings.Count(text, "public.gen_random_bytes(") != 4 {
		t.Fatal("Schema57 owner identity source must generate exactly eight UUIDs and four public identities")
	}
	for _, forbidden := range []string{
		"clock_timestamp", "statement_timestamp", "transaction_timestamp",
		"GRANT EXECUTE", "GRANT USAGE", "INSERT INTO", "UPDATE ",
		"DELETE FROM", "ON CONFLICT", "COMMIT", "ROLLBACK",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 owner identity source acquired forbidden surface %q", forbidden)
		}
	}
}
