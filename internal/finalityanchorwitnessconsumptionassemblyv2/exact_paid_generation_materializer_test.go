package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestExactPaidGenerationMaterializerPureBoundaryV1(t *testing.T) {
	source, err := os.ReadFile("exact_paid_generation_materializer.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	start := strings.Index(text, "func materializeExactPaidGenerationV1")
	if start < 0 {
		t.Fatal("production A30 entry is absent")
	}
	function := text[start:]
	for _, required := range []string{
		"projectExactPaidPostLockSourceV1", "reflect.DeepEqual", "exactPaidSealedAuthorityAnchorFromCompleteV1",
		"mapV28ExactPaidSealedEffectInvoiceV1", "buildV28ExactPaidGenerationPlanV1",
	} {
		if !strings.Contains(function, required) {
			t.Fatalf("production A30 lost anchor %q", required)
		}
	}
	for _, forbidden := range []string{"queryRowV1", "queryV1", ".Exec(", "time.Now(", "INSERT ", "UPDATE ", "DELETE ", ".Commit("} {
		if strings.Contains(function, forbidden) {
			t.Fatalf("production A30 contains forbidden mechanism %q", forbidden)
		}
	}
}

func TestExactPaidGenerationMaterializerRejectsEmptyInputV1(t *testing.T) {
	if _, err := materializeExactPaidGenerationV1(exactPaidCompleteLockedFactsPGV1{}, exactPaidOwnerIdentityGeneratorResultV1{}); !errors.Is(err, errExactPaidGenerationMaterializerV1) {
		t.Fatalf("production A30 accepted empty inputs: %v", err)
	}
}
