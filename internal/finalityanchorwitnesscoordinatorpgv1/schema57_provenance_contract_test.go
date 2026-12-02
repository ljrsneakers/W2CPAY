package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57ProvenanceLocksV3AuthorityAfterTopologyV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_provenance_v1.sql"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	required := []string{
		"_lock_v28_exact_paid_provenance_v1(",
		"._lock_v28_exact_paid_provider_topology_v1(",
		"FROM chain.chain_discovery_transaction_provenance_v1 AS provenance",
		"FOR SHARE OF provenance",
		"FROM chain.chain_discovery_aggregations_v3 AS aggregation",
		"FOR SHARE OF aggregation",
		"FROM chain.chain_discovery_promotions_v1 AS promotion",
		"FOR SHARE OF promotion",
		"provenance_row.activation_attribution <> 'EXACT'",
		"aggregation_row.status <> 'COMMITTED'",
		"promotion_row.status <> 'PROMOTED'",
		"REVOKE ALL ON FUNCTION",
		"FROM PUBLIC;",
		"SECURITY DEFINER",
	}
	for _, marker := range required {
		if !strings.Contains(text, marker) {
			t.Fatalf("Schema57 provenance source lost %q", marker)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1", "GRANT EXECUTE", "GRANT USAGE",
		"INSERT INTO", "UPDATE chain.", "DELETE FROM", "clock_timestamp", "ON CONFLICT",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 provenance source acquired forbidden surface %q", forbidden)
		}
	}
	position := -1
	for _, marker := range []string{
		"._lock_v28_exact_paid_provider_topology_v1(",
		"FROM chain.chain_discovery_transaction_provenance_v1 AS provenance",
		"FROM chain.chain_discovery_aggregations_v3 AS aggregation",
		"FROM chain.chain_discovery_promotions_v1 AS promotion",
	} {
		next := strings.Index(text, marker)
		if next <= position {
			t.Fatalf("Schema57 provenance lock order drifted at %q", marker)
		}
		position = next
	}
}
