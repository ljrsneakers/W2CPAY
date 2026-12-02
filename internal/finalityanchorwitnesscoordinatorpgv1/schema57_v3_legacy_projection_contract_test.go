package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57V3LegacyProjectionIsOwnerOnlyReplaySafeV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_v3_legacy_projection_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_ensure_v28_exact_paid_v3_legacy_projection_v1(",
		"current_setting('transaction_isolation') <> 'serializable'",
		"'w2cpay-v28-v3-legacy-projection:'",
		"FOR UPDATE OF cursor_state",
		"derived_cohort_id := transaction_row.chain_asset_id;",
		"derived_batch_id := transaction_row.id;",
		"W2CPAY_V28_V3_LEGACY_INDEPENDENCE_V1",
		"W2CPAY_V28_V3_LEGACY_COMPARISON_V1",
		"INSERT INTO chain.chain_discovery_cohorts",
		"INSERT INTO chain.chain_dual_discovery_batches",
		"INSERT INTO chain.chain_dual_discovery_block_observations",
		"INSERT INTO chain.chain_dual_discovery_event_observations",
		"INSERT INTO chain.chain_dual_discovery_event_decisions",
		"ON CONFLICT (batch_id) DO NOTHING",
		"'PROJECTED' ELSE 'REPLAYED'",
		"SECURITY DEFINER",
		"REVOKE ALL ON FUNCTION",
		"FROM PUBLIC;",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 V3 legacy projection source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"pg_catalog.gen_random_uuid()", "public.gen_random_bytes(",
		"clock_timestamp", "statement_timestamp", "GRANT EXECUTE",
		"GRANT USAGE", "COMMIT;", "ROLLBACK;", "DELETE FROM",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 V3 legacy projection acquired forbidden surface %q", forbidden)
		}
	}
}
