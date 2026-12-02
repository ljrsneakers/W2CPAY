package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExactPaidLockedFactsPGRowABILoaderRequirementsAreCodeOwnedAndUnapprovedV1(t *testing.T) {
	requirements := exactPaidLockedFactsPGRowABILoaderRequirementsV1()
	refusals := exactPaidLockedFactsPGRowABILoaderRefusalsV1()
	if len(requirements) != 14 || len(refusals) != 13 {
		t.Fatalf("unexpected row-ABI/loader contract cardinality: requirements=%d refusals=%d", len(requirements), len(refusals))
	}
	seen := map[string]bool{}
	for _, value := range append(requirements, refusals...) {
		if value == "" || strings.TrimSpace(value) != value || seen[value] {
			t.Fatalf("noncanonical or duplicate row-ABI/loader contract row: %q", value)
		}
		seen[value] = true
	}
	if got, want := exactPaidLockedFactsPGRowABILoaderRequirementsSHA256V1(), "1a7139eb08ba294e4f35e044d054c110d55e8826a60f807fcb4ba170d314704d"; got != want {
		t.Fatalf("row-ABI/loader requirements digest drifted: got %s want %s", got, want)
	}
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("requirements gate incorrectly approved a PostgreSQL row ABI or loader")
	}
	if !errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) {
		t.Fatal("row-ABI/loader gate changed durable carrier approval")
	}

	requirements[0] = "caller-mutation"
	refusals[0] = "caller-mutation"
	if exactPaidLockedFactsPGRowABILoaderRequirementsV1()[0] == "caller-mutation" ||
		exactPaidLockedFactsPGRowABILoaderRefusalsV1()[0] == "caller-mutation" {
		t.Fatal("caller mutated the code-owned row-ABI/loader inventory")
	}
}

func TestExactPaidLockedFactsPGRowABILoaderImplementationRemainsAbsentV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	allowed := filepath.Clean(filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_pg_row_abi_loader_requirements.go"))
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
				"exactPaidLockedFactsPGRowABILoaderApprovalV1(",
				"NewExactPaidLockedFactsPGLoader",
				"LoadV28ExactPaidLockedFacts",
				"ApplyOrResolveV28ExactPaid",
			} {
				if strings.Contains(text, forbidden) {
					t.Fatalf("unapproved row ABI, loader or source exists in %s: %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
