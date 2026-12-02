package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExactPaidOwnerOnlyProvisionerRequirementsAreCodeOwnedAndUnapprovedV1(t *testing.T) {
	requirements := exactPaidOwnerOnlyProvisionerRequirementsV1()
	refusals := exactPaidOwnerOnlyProvisionerRefusalsV1()
	if len(requirements) != 15 || len(refusals) != 15 {
		t.Fatalf("unexpected owner-only provisioner contract cardinality: requirements=%d refusals=%d", len(requirements), len(refusals))
	}
	seen := map[string]bool{}
	for _, value := range append(requirements, refusals...) {
		if value == "" || strings.TrimSpace(value) != value || seen[value] {
			t.Fatalf("noncanonical or duplicate owner-only provisioner contract row: %q", value)
		}
		seen[value] = true
	}
	if got, want := exactPaidOwnerOnlyProvisionerRequirementsSHA256V1(), "5409b834ac147ba9dac5fff103eff788b7281825c46884163560701c82ff332b"; got != want {
		t.Fatalf("owner-only provisioner requirements digest drifted: got %s want %s", got, want)
	}
	if !errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) {
		t.Fatal("requirements gate incorrectly approved an owner-only provisioner")
	}
	if !errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) {
		t.Fatal("provisioner gate changed durable carrier approval")
	}
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("provisioner gate changed PostgreSQL row-ABI or loader approval")
	}

	requirements[0] = "caller-mutation"
	refusals[0] = "caller-mutation"
	if exactPaidOwnerOnlyProvisionerRequirementsV1()[0] == "caller-mutation" ||
		exactPaidOwnerOnlyProvisionerRefusalsV1()[0] == "caller-mutation" {
		t.Fatal("caller mutated the code-owned owner-only provisioner inventory")
	}
}

func TestExactPaidOwnerOnlyProvisionerDatabaseActivationRemainsAbsentV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	allowed := filepath.Clean(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_owner_only_provisioner_requirements.go"))
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || strings.HasSuffix(path, "_test.go") || filepath.Clean(path) == allowed ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			text := string(raw)
			for _, forbidden := range []string{
				"exactPaidOwnerOnlyProvisionerApprovalV1(",
				"ProvisionV28ExactPaidProtectedEnvelope",
				"NewExactPaidOwnerOnlyProvisioner",
				"_provision_v28_exact_paid",
				"provision_v28_exact_paid",
			} {
				if strings.Contains(text, forbidden) {
					t.Fatalf("unapproved owner-only provisioner exists in %s: %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	source, err := os.ReadFile(allowed)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"add4b1953ab277833404d10fb7df81cca708f11c8e4446b629a35d696fe98a40",
		"_lock_creation_v2",
		"_lock_admission_consumption_rows_v2",
		"newExactPaidProtectedInvoiceLocatorV1",
		"newExactPaidProtectedEffectEnvelopeV1",
	} {
		if !strings.Contains(string(source), required) {
			t.Fatalf("owner-only provisioner requirements lost frozen dependency: %q", required)
		}
	}
	for _, forbidden := range []string{
		"\"context\"", "\"database/sql\"", "github.com/jackc/pgx", "\"time\"", "callback", "Begin(", "Commit(", "Rollback(", "Exec(", "Query(",
	} {
		if strings.Contains(string(source), forbidden) {
			t.Fatalf("requirements gate acquired transaction or database capability: %q", forbidden)
		}
	}
}
