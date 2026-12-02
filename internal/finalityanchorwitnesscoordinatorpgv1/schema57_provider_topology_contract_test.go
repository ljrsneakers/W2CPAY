package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57ProviderTopologyContinuesFrozenOwnerLockOrderV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_provider_topology_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_lock_v28_exact_paid_provider_topology_v1(",
		"._lock_v28_exact_paid_money_head_v1(",
		"FROM chain.chain_provider_groups AS provider_group",
		"FOR SHARE OF provider_group",
		"FROM chain.chain_providers AS provider",
		"FOR SHARE OF provider",
		"FROM chain.chain_provider_endpoints AS endpoint",
		"FOR SHARE OF endpoint",
		"FROM chain.chain_dual_discovery_event_decisions AS event_state",
		"FOR SHARE OF batch_state, event_state",
		"group_count <> 2",
		"provider_count <> 2",
		"endpoint_count <> 2",
		"discovery_row.comparison_status <> 'AGREED'",
		"REVOKE ALL ON FUNCTION",
		"FROM PUBLIC;",
		"SET LOCAL ROLE w2cpay_fa_workflow_owner",
		"SECURITY DEFINER",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 provider-topology source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1",
		"GRANT EXECUTE",
		"GRANT USAGE",
		"INSERT INTO",
		"UPDATE chain.",
		"UPDATE payments.",
		"DELETE FROM",
		"clock_timestamp",
		"statement_timestamp",
		"ON CONFLICT",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 provider-topology source acquired forbidden surface %q", forbidden)
		}
	}

	ordered := []string{
		"._lock_v28_exact_paid_money_head_v1(",
		"PERFORM provider_group.id",
		"PERFORM provider.id",
		"PERFORM endpoint.id",
		"FROM chain.chain_dual_discovery_event_decisions AS event_state",
	}
	position := -1
	for _, marker := range ordered {
		next := strings.Index(text, marker)
		if next <= position {
			t.Fatalf("Schema57 provider-topology lock order drifted at %q", marker)
		}
		position = next
	}
}
