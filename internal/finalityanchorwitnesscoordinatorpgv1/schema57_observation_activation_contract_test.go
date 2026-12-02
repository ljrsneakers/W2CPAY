package finalityanchorwitnesscoordinatorpgv1

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSchema57ObservationActivationContinuesV3OwnerLockOrderV1(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve coordinator package")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(
		root, "internal", "finalityauthoritysql", "schema57_v28_exact_paid_observation_activation_v1.sql",
	))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, required := range []string{
		"_lock_v28_exact_paid_observation_activation_v1(",
		"._lock_v28_exact_paid_provenance_v1(",
		"FROM chain.chain_discovery_observations_v3 AS observation",
		"FOR SHARE OF observation",
		"FROM chain.chain_provider_groups AS provider_group",
		"FOR SHARE OF provider_group",
		"FROM chain.chain_provider_manifests AS provider_manifest",
		"FOR UPDATE OF provider_manifest",
		"FROM chain.chain_production_activation_attestations_v1 AS attestation",
		"FOR UPDATE OF attestation",
		"FROM chain.chain_activation_requests_v1 AS request",
		"FOR UPDATE OF request",
		"activation_request.status <> 'ATTESTED'",
		"activation_attestation.independence_claim_sha256 <>",
		"activation_request.request_fingerprint_sha256",
		"REVOKE ALL ON FUNCTION",
		"FROM PUBLIC;",
		"SECURITY DEFINER",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("Schema57 observation-activation source lost %q", required)
		}
	}
	for _, forbidden := range []string{
		"apply_or_resolve_v28_exact_paid_v1", "GRANT EXECUTE", "GRANT USAGE",
		"INSERT INTO", "UPDATE chain.", "DELETE FROM", "clock_timestamp",
		"statement_timestamp", "ON CONFLICT",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Schema57 observation-activation source acquired forbidden surface %q", forbidden)
		}
	}
	position := -1
	for _, marker := range []string{
		"._lock_v28_exact_paid_provenance_v1(",
		"WHERE observation.id = provenance.source_a_observation_id",
		"WHERE observation.id = provenance.source_b_observation_id",
		"PERFORM provider_group.id",
		"PERFORM provider_manifest.id",
		"FROM chain.chain_production_activation_attestations_v1 AS attestation",
		"FROM chain.chain_activation_requests_v1 AS request",
	} {
		next := strings.Index(text, marker)
		if next <= position {
			t.Fatalf("Schema57 observation-activation lock order drifted at %q", marker)
		}
		position = next
	}
}
