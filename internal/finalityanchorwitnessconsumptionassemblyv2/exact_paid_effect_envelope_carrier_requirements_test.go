package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExactPaidProtectedEffectEnvelopeCarrierRequirementsAreCodeOwnedAndUnapprovedV1(t *testing.T) {
	requirements := exactPaidProtectedEffectEnvelopeCarrierRequirementsV1()
	refusals := exactPaidProtectedEffectEnvelopeCarrierRefusalsV1()
	if len(requirements) != 13 || len(refusals) != 11 {
		t.Fatalf("unexpected carrier contract cardinality: requirements=%d refusals=%d", len(requirements), len(refusals))
	}
	seen := map[string]bool{}
	for _, value := range append(requirements, refusals...) {
		if value == "" || strings.TrimSpace(value) != value || seen[value] {
			t.Fatalf("noncanonical or duplicate carrier contract row: %q", value)
		}
		seen[value] = true
	}
	if got, want := exactPaidProtectedEffectEnvelopeCarrierRequirementsSHA256V1(), "f922c3b14c5efa42ece77c2ef899739447142ce5ea7193712ca0b4dbe00a01f2"; got != want {
		t.Fatalf("carrier requirements digest drifted: got %s want %s", got, want)
	}
	if !errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) {
		t.Fatal("requirements gate incorrectly approved a durable carrier")
	}
	if !errors.Is(exactPaidProtectedInvoiceLocatorCarrierApprovalV1(), errExactPaidProtectedInvoiceLocatorCarrierV1) {
		t.Fatal("envelope requirements gate changed locator carrier approval")
	}

	requirements[0] = "caller-mutation"
	refusals[0] = "caller-mutation"
	if exactPaidProtectedEffectEnvelopeCarrierRequirementsV1()[0] == "caller-mutation" ||
		exactPaidProtectedEffectEnvelopeCarrierRefusalsV1()[0] == "caller-mutation" {
		t.Fatal("caller mutated the code-owned carrier inventory")
	}
}

func TestExactPaidProtectedEffectEnvelopeCarrierDatabaseActivationRemainsAbsentV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	allowed := map[string]bool{
		filepath.Clean(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_effect_envelope.go")):                      true,
		filepath.Clean(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_effect_envelope_carrier_requirements.go")): true,
		filepath.Clean(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_physical_carrier_candidate_a.go")):         true,
		filepath.Clean(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_sealed_authority.go")):                     true,
		filepath.Clean(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_owner_carrier.go")):                        true,
		filepath.Clean(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_owner_envelope.go")):                       true,
		filepath.Clean(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_source_projector.go")):           true,
		filepath.Clean(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_sealed_authority_pg.go")):                  true,
	}
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) || allowed[filepath.Clean(path)] {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			text := string(raw)
			for _, forbidden := range []string{
				"newExactPaidProtectedEffectEnvelopeV1(",
				"parseCanonicalExactPaidProtectedEffectEnvelopeV1(",
				"exactPaidProtectedEffectEnvelopeCarrierApprovalV1(",
				"ProvisionExactPaidProtectedEffectEnvelope",
			} {
				if strings.Contains(text, forbidden) {
					t.Fatalf("unapproved carrier provisioner or consumer exists in %s: %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
