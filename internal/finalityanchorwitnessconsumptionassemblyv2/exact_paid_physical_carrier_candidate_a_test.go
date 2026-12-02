package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"strings"
	"testing"
)

func TestExactPaidPhysicalCarrierCandidateAIsCodeOwnedButUnapprovedV1(t *testing.T) {
	inventory := exactPaidPhysicalCarrierCandidateAInventoryCopyV1()
	refusals := exactPaidPhysicalCarrierCandidateARefusalsV1()
	if len(inventory) != 14 || len(refusals) != 9 {
		t.Fatalf("unexpected physical carrier candidate cardinality: inventory=%d refusals=%d", len(inventory), len(refusals))
	}
	seen := map[string]bool{}
	for _, value := range append(inventory, refusals...) {
		if value == "" || strings.TrimSpace(value) != value || seen[value] {
			t.Fatalf("noncanonical or duplicate physical carrier candidate row: %q", value)
		}
		seen[value] = true
	}
	if got, want := exactPaidPhysicalCarrierCandidateASHA256V1(), "add4b1953ab277833404d10fb7df81cca708f11c8e4446b629a35d696fe98a40"; got != want {
		t.Fatalf("physical carrier candidate A digest drifted: got %s want %s", got, want)
	}

	if !errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) {
		t.Fatal("candidate A incorrectly approved the production durable carrier")
	}
	if !errors.Is(exactPaidProtectedInvoiceLocatorCarrierApprovalV1(), errExactPaidProtectedInvoiceLocatorCarrierV1) {
		t.Fatal("candidate A incorrectly approved the protected Invoice locator carrier")
	}
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) {
		t.Fatal("candidate A incorrectly approved the PostgreSQL row ABI or loader")
	}

	inventory[0] = "caller-mutation"
	refusals[0] = "caller-mutation"
	if exactPaidPhysicalCarrierCandidateAInventoryCopyV1()[0] == "caller-mutation" ||
		exactPaidPhysicalCarrierCandidateARefusalsV1()[0] == "caller-mutation" {
		t.Fatal("caller mutated the code-owned physical carrier candidate")
	}
}

func TestExactPaidPhysicalCarrierCandidateASelectsNoProductionSurfaceV1(t *testing.T) {
	for _, row := range exactPaidPhysicalCarrierCandidateAInventoryCopyV1() {
		if strings.Contains(row, "approved") && !strings.Contains(row, "remain-unassigned") {
			t.Fatalf("candidate inventory overclaims production approval: %s", row)
		}
	}
	if exactPaidProtectedEffectEnvelopeCarrierApprovalV1() == nil {
		t.Fatal("candidate selection opened the durable carrier approval gate")
	}
}
