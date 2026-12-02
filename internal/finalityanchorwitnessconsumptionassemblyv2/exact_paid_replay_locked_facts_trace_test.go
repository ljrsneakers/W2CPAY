package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestV28ExactPaidReplayLockedFactsTraceReturnsSamePermanentReceiptV1(t *testing.T) {
	anchor, observed, expectedRaw, expectedSHA := exactPaidReplayFixtureV1(t, "replay-trace-positive", nil)
	trace := exactPaidReplayLockedFactsTraceFixtureV1(t, anchor, observed)
	direct, err := validateV28ExactPaidReplayV1(anchor, observed)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 100; attempt++ {
		traced, err := validateV28ExactPaidReplayLockedFactsTraceV1(trace, anchor, observed)
		if err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		raw, digest, commitRequired, writes, err := traced.snapshotV1()
		if err != nil || commitRequired || len(writes) != 0 ||
			!bytes.Equal(raw, expectedRaw) || digest != expectedSHA {
			t.Fatalf("attempt %d trace replay drift: sha=%s commit=%t writes=%v err=%v", attempt, digest, commitRequired, writes, err)
		}
		directRaw, directSHA, _, _, err := direct.snapshotV1()
		if err != nil || !bytes.Equal(raw, directRaw) || digest != directSHA {
			t.Fatalf("attempt %d changed direct replay result", attempt)
		}
	}
}

func TestV28ExactPaidReplayAndFreshLockedFactsResidueAreMutuallyExclusiveV1(t *testing.T) {
	anchor, observed, _, _ := exactPaidReplayFixtureV1(t, "replay-trace-exclusive", nil)
	validated, err := validateV28ExactPaidReplayMaterialV1(anchor, observed)
	if err != nil {
		t.Fatal(err)
	}
	fresh := exactPaidLockedFactsTraceFixtureV1(validated.fields)
	if _, err := validateV28ExactPaidReplayLockedFactsTraceV1(fresh, anchor, observed); !errors.Is(err, errExactPaidLockedFactsTraceV1) {
		t.Fatalf("fresh absence trace accepted by replay: %v", err)
	}
	replay := exactPaidReplayLockedFactsTraceFixtureV1(t, anchor, observed)
	if _, err := validateV28ExactPaidFreshLockedFactsTraceV1(replay, validated.fields); !errors.Is(err, errExactPaidLockedFactsTraceV1) {
		t.Fatalf("replay residue accepted by fresh trace: %v", err)
	}
}

func TestV28ExactPaidReplayLockedFactsTraceRejectsShapeAndPermanentSetDriftV1(t *testing.T) {
	anchor, observed, _, _ := exactPaidReplayFixtureV1(t, "replay-trace-drift", nil)
	valid := exactPaidReplayLockedFactsTraceFixtureV1(t, anchor, observed)
	tests := []struct {
		name   string
		change func(*exactPaidLockedFactsTraceV1)
	}{
		{"missing step", func(value *exactPaidLockedFactsTraceV1) { value.Steps = value.Steps[:13] }},
		{"duplicate step", func(value *exactPaidLockedFactsTraceV1) { value.Steps[3] = value.Steps[2] }},
		{"swapped step", func(value *exactPaidLockedFactsTraceV1) {
			value.Steps[4], value.Steps[5] = value.Steps[5], value.Steps[4]
		}},
		{"wrong mode", func(value *exactPaidLockedFactsTraceV1) { value.Steps[2].Mode = exactPaidLockedModeUpdateV1 }},
		{"wrong scope", func(value *exactPaidLockedFactsTraceV1) { value.Steps[10].ScopeKeys[0] = "intent:spliced" }},
		{"unsorted scope", func(value *exactPaidLockedFactsTraceV1) {
			value.Steps[0].ScopeKeys[0], value.Steps[0].ScopeKeys[1] = value.Steps[0].ScopeKeys[1], value.Steps[0].ScopeKeys[0]
		}},
		{"duplicate row", func(value *exactPaidLockedFactsTraceV1) { value.Steps[5].RowKeys[1] = value.Steps[5].RowKeys[0] }},
		{"missing allocation", func(value *exactPaidLockedFactsTraceV1) { value.Steps[12].RowKeys = nil }},
		{"extra allocation", func(value *exactPaidLockedFactsTraceV1) {
			value.Steps[12].RowKeys = append(value.Steps[12].RowKeys, "allocation:spliced")
		}},
		{"spliced allocation", func(value *exactPaidLockedFactsTraceV1) { value.Steps[12].RowKeys[0] = "allocation:spliced" }},
		{"missing history", func(value *exactPaidLockedFactsTraceV1) { value.Steps[13].RowKeys = value.Steps[13].RowKeys[1:] }},
		{"extra permanent row", func(value *exactPaidLockedFactsTraceV1) {
			value.Steps[13].RowKeys = append(value.Steps[13].RowKeys, "receipt-effect:spliced")
		}},
		{"spliced history", replaceExactPaidReplayTraceKeyV1("history:", "history:spliced")},
		{"spliced outbox", replaceExactPaidReplayTraceKeyV1("outbox:", "outbox:spliced")},
		{"spliced hold", replaceExactPaidReplayTraceKeyV1("hold:", "hold:spliced")},
		{"spliced receipt", replaceExactPaidReplayTraceKeyV1("receipt-effect:", "receipt-effect:spliced")},
		{"spliced ack", replaceExactPaidReplayTraceKeyV1("ack-outbox:", "ack-outbox:spliced")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			trace := cloneExactPaidLockedFactsTraceV1(valid)
			test.change(&trace)
			if _, err := validateV28ExactPaidReplayLockedFactsTraceV1(trace, anchor, observed); !errors.Is(err, errExactPaidLockedFactsTraceV1) {
				t.Fatalf("error = %v; want replay locked-facts invariant", err)
			}
		})
	}
}

func TestV28ExactPaidReplayLockedFactsTraceRejectsPostTraceAuthorityOrObservationDriftV1(t *testing.T) {
	anchor, observed, _, _ := exactPaidReplayFixtureV1(t, "replay-trace-post-drift", nil)
	trace := exactPaidReplayLockedFactsTraceFixtureV1(t, anchor, observed)

	zeroAnchor := exactPaidSealedAuthorityAnchorV1{}
	if _, err := validateV28ExactPaidReplayLockedFactsTraceV1(trace, zeroAnchor, observed); !errors.Is(err, errExactPaidLockedFactsTraceV1) {
		t.Fatalf("zero anchor error = %v", err)
	}
	observed.Allocations[0].AllocatedAmountAtomic = "2000000"
	if _, err := validateV28ExactPaidReplayLockedFactsTraceV1(trace, anchor, observed); !errors.Is(err, errExactPaidLockedFactsTraceV1) {
		t.Fatalf("observation drift error = %v", err)
	}
}

func TestV28ExactPaidReplayLockedFactsTraceSurfaceIsPrivateSemanticOnlyV1(t *testing.T) {
	function := reflect.ValueOf(validateV28ExactPaidReplayLockedFactsTraceV1)
	if function.Type().NumIn() != 3 || function.Type().NumOut() != 2 {
		t.Fatal("replay trace validator surface drift")
	}
	for _, field := range []string{"SQL", "Query", "Rows", "OID", "Null", "Transaction", "Callback", "Decision", "Digest"} {
		if _, exists := reflect.TypeOf(exactPaidLockedFactTraceStepV1{}).FieldByName(field); exists {
			t.Fatalf("physical or caller authority escaped into semantic trace: %s", field)
		}
	}
}

func exactPaidReplayLockedFactsTraceFixtureV1(
	t *testing.T,
	anchor exactPaidSealedAuthorityAnchorV1,
	observed exactPaidReplayObservationV1,
) exactPaidLockedFactsTraceV1 {
	t.Helper()
	validated, err := validateV28ExactPaidReplayMaterialV1(anchor, observed)
	if err != nil {
		t.Fatal(err)
	}
	trace := exactPaidLockedFactsTraceFixtureV1(validated.fields)
	trace.Steps[12].RowKeys = sortedExactPaidLockedKeysV1("allocation:" + validated.receipt.AllocationID)
	trace.Steps[13].RowKeys = sortedExactPaidLockedKeysV1(
		"ack-outbox:"+validated.receipt.ProtectedConsumerOutboxID,
		"history:"+validated.receipt.DetectedHistoryID,
		"history:"+validated.receipt.ConfirmingHistoryID,
		"history:"+validated.receipt.PaidHistoryID,
		"hold:"+validated.receipt.FulfillmentHoldID,
		"outbox:"+validated.receipt.DetectedOutboxID,
		"outbox:"+validated.receipt.ConfirmingOutboxID,
		"outbox:"+validated.receipt.PaidOutboxID,
		"receipt-effect:"+validated.receipt.EffectID,
	)
	return trace
}

func replaceExactPaidReplayTraceKeyV1(prefix, replacement string) func(*exactPaidLockedFactsTraceV1) {
	return func(value *exactPaidLockedFactsTraceV1) {
		for index, key := range value.Steps[13].RowKeys {
			if strings.HasPrefix(key, prefix) {
				value.Steps[13].RowKeys[index] = replacement
				return
			}
		}
	}
}
