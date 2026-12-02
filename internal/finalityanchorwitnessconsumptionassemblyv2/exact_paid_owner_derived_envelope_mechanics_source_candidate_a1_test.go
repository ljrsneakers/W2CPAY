package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1IsCodeOwnedAndNonactivatingV1(t *testing.T) {
	inventory := exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1InventoryCopyV1()
	refusals := exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1RefusalsV1()
	if len(inventory) != 13 || len(refusals) != 9 {
		t.Fatalf("unexpected A1 candidate cardinality: inventory=%d refusals=%d", len(inventory), len(refusals))
	}
	seen := map[string]bool{}
	for _, value := range append(inventory, refusals...) {
		if value == "" || strings.TrimSpace(value) != value || seen[value] {
			t.Fatalf("noncanonical or duplicate A1 candidate row: %q", value)
		}
		seen[value] = true
	}
	if got, want := exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1SHA256V1(), "52c8d978fa051c8c76e95bbb992862284637171ca1bdb95a041dd5c2a2aff797"; got != want {
		t.Fatalf("A1 candidate digest drifted: got %s want %s", got, want)
	}
	if !errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) {
		t.Fatal("A1 catalog candidate incorrectly approved an owner-derived source")
	}
	if !errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) {
		t.Fatal("A1 catalog candidate incorrectly approved a provisioner")
	}
	inventory[0] = "caller-mutation"
	refusals[0] = "caller-mutation"
	if exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1InventoryCopyV1()[0] == "caller-mutation" ||
		exactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1RefusalsV1()[0] == "caller-mutation" {
		t.Fatal("caller mutated A1 candidate inventory")
	}
}

func TestExactPaidOwnerDerivedEnvelopeMechanicsSourceCandidateA1MatchesIntentSQLV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	candidatePath := filepath.Join(root, "tests", "candidates", "finality_anchor_witness_intent_pg_v2", "candidate.sql")
	contractPath := filepath.Join(root, "tests", "candidates", "finality_anchor_witness_intent_pg_v2", "contract.sql")
	candidateRaw, err := os.ReadFile(candidatePath)
	if err != nil {
		t.Fatal(err)
	}
	contractRaw, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	candidate := string(candidateRaw)
	contract := string(contractRaw)
	for _, field := range []string{
		"effect_payload_operation_id", "effect_payload_target_aggregate_id",
		"effect_payload_expected_aggregate_version", "effect_payload_expected_aggregate_state_sha256",
		"effect_payload_next_aggregate_version", "effect_payload_next_aggregate_state_sha256",
	} {
		if strings.Count(candidate, "NEW."+field+" IS DISTINCT FROM OLD."+field) != 1 {
			t.Fatalf("A1 field is not exactly immutable in revocation trigger: %s", field)
		}
		if !strings.Contains(contract, field) {
			t.Fatalf("A1 SQL contract does not cover field: %s", field)
		}
	}
	for _, required := range []string{
		"CONSTRAINT effect_payload_expected_version_range",
		"CONSTRAINT effect_payload_next_version_range",
		"CONSTRAINT effect_payload_version_step",
		"CONSTRAINT effect_payload_state_change",
		"FINALITY_ANCHOR_WITNESS_INTENT_PG_V2_EXACT_PAID_MECHANICS_SOURCE_A1_SQL_CONTRACT_OK",
	} {
		if !strings.Contains(candidate+contract, required) {
			t.Fatalf("A1 SQL shape lost required contract: %s", required)
		}
	}
	if strings.Contains(candidate, "RETURNS TABLE(\n  effect_payload_") ||
		strings.Contains(candidate, "RETURN QUERY\n  SELECT effect.effect_payload_") {
		t.Fatal("existing runtime loader exposed A1 mechanics fields")
	}
}
