package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestExactPaidAuthoritativeConsumptionJoinRejectsMixedV1(t *testing.T) {
	observed := exactPaidAuthoritativeConsumptionObservationV1{
		materialized: &exactPaidGenerationMaterializerResultV1{},
		permanent:    exactPaidReplayObservationV1{Receipts: []ExactPaidReceiptV1{{}}},
	}
	if _, err := joinExactPaidAuthoritativeConsumptionV1(observed); !errors.Is(err, errExactPaidAuthoritativeConsumptionJoinV1) {
		t.Fatalf("production A32 accepted mixed fresh/replay state: %v", err)
	}
}

func TestExactPaidAuthoritativeConsumptionJoinShapeV1(t *testing.T) {
	source, err := os.ReadFile("exact_paid_authoritative_consumption_join.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"len(observed.permanent.Receipts)", "len(observed.permanent.PaidInvoices)",
		"len(observed.permanent.Allocations)", "len(observed.permanent.HistorySets)",
		"len(observed.permanent.OutboxSets)", "len(observed.permanent.HoldCreations)",
		"len(observed.permanent.Acknowledgments)", "permanentAbsent", "permanentExact",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("production A32 lost seven-family anchor %q", required)
		}
	}
	for _, forbidden := range []string{"QueryRow", "queryRowV1", ".Exec(", "time.Now(", "INSERT ", "UPDATE ", "DELETE ", ".Commit("} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("production A32 contains forbidden mechanism %q", forbidden)
		}
	}
}

func TestExactPaidAuthoritativeFreshJoinOwnsLoadedTraceV1(t *testing.T) {
	function := reflect.TypeOf(validateExactPaidAuthoritativeFreshJoinV1)
	if function.NumIn() != 2 {
		t.Fatalf("fresh authoritative join accepts caller trace authority: inputs=%d", function.NumIn())
	}
	source, err := os.ReadFile("exact_paid_authoritative_consumption_join.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(source), "buildExactPaidFreshLockedFactsTracePGV1(complete, materialized)") {
		t.Fatal("fresh authoritative join does not derive trace from the completed PostgreSQL observation")
	}
}

func TestExactPaidAuthoritativeReplayJoinOwnsPermanentObservationAndTraceV1(t *testing.T) {
	function := reflect.TypeOf(validateExactPaidAuthoritativeReplayJoinV1)
	if function.NumIn() != 1 {
		t.Fatalf("replay authoritative join accepts caller permanent or trace authority: inputs=%d", function.NumIn())
	}
	source, err := os.ReadFile("exact_paid_authoritative_consumption_join.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"projectExactPaidPermanentObservationPGV1(complete)",
		"buildExactPaidReplayLockedFactsTracePGV1(complete, permanent)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("replay authoritative join lost internally derived input %q", required)
		}
	}
}
