package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57PostLockDecisionOwnsEvidenceAndSoleClockV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_post_lock_decision_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_decide_v28_exact_paid_post_lock_v1(",
		"._lock_v28_exact_paid_effect_sets_v1(",
		"FROM chain.chain_finality_decision_evidence AS evidence",
		"FROM chain.chain_finality_attestations AS attestation",
		"FROM chain.chain_provider_manifest_revocations AS revocation",
		"FROM chain.chain_production_activation_revocations_v1 AS revocation",
		"FROM chain.chain_dual_discovery_event_decisions AS event_state",
		"payments.compute_finalized_exact_match_evidence_v1(",
		"legacy_match_evidence =",
		"candidate.id <> authority.activation_attestation_id",
		"owner_clock := pg_catalog.clock_timestamp();",
		"result_decision := 'ELIGIBLE';",
		"owner_clock >= compliance_row.checked_at",
		"owner_clock < authority.reservation_expires_at",
		"REVOKE ALL ON FUNCTION",
		"FROM PUBLIC;",
		"SECURITY DEFINER",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 post-lock decision source lost %q", required)
		}
	}
	if strings.Count(text, "pg_catalog.clock_timestamp()") != 1 {
		t.Fatal("Schema57 post-lock decision must own exactly one clock read")
	}
	for _, forbidden := range []string{
		"GRANT EXECUTE", "GRANT USAGE", "INSERT INTO", "UPDATE chain.",
		"UPDATE payments.", "DELETE FROM", "statement_timestamp", "ON CONFLICT",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 post-lock decision acquired forbidden surface %q", forbidden)
		}
	}
}
