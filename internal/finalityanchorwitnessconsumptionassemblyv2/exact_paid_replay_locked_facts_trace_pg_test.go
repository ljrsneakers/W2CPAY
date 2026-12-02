package finalityanchorwitnessconsumptionassemblyv2

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestExactPaidReplayLockedFactsTracePGRejectsUnprojectedInputV1(t *testing.T) {
	if _, err := buildExactPaidReplayLockedFactsTracePGV1(
		exactPaidCompleteLockedFactsPGV1{}, exactPaidReplayObservationV1{},
	); !errors.Is(err, errExactPaidReplayLockedFactsTracePGV1) {
		t.Fatalf("empty replay trace source accepted: %v", err)
	}
}

func TestExactPaidReplayLockedFactsTracePGSurfaceV1(t *testing.T) {
	source, err := os.ReadFile("exact_paid_replay_locked_facts_trace_pg.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"sameExactPaidLockedFactsForPostLockV1", "projectExactPaidPermanentObservationPGV1(complete)",
		"reflect.DeepEqual(projected, permanent)", "exactPaidTopologyLockedKeysPGV1",
		"exactPaidProvenanceLockedKeysPGV1", "exactPaidObservationLockedKeysPGV1",
		"exactPaidActivationLockedKeysPGV1", "allocation:", "receipt-effect:", "ack-outbox:",
		"validateV28ExactPaidReplayLockedFactsTraceV1",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("replay loaded trace lost anchor %q", required)
		}
	}
	for _, forbidden := range []string{".Exec(", ".Query(", "time.Now(", "INSERT ", "UPDATE ", "DELETE ", ".Commit("} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("replay loaded trace acquired mutation authority %q", forbidden)
		}
	}
}
