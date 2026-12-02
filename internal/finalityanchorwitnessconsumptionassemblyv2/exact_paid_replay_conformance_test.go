package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

func TestV28ExactPaidReplayReturnsPermanentReceiptWithZeroWritesV1(t *testing.T) {
	anchor, observed, expectedRaw, expectedSHA := exactPaidReplayFixtureV1(t, "replay-positive", nil)
	for attempt := 0; attempt < 100; attempt++ {
		result, err := validateV28ExactPaidReplayV1(anchor, observed)
		if err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		raw, digest, commitRequired, writes, err := result.snapshotV1()
		if err != nil || commitRequired || len(writes) != 0 ||
			!bytes.Equal(raw, expectedRaw) || digest != expectedSHA {
			t.Fatalf("attempt %d replay drift: sha=%s commit=%t writes=%v err=%v", attempt, digest, commitRequired, writes, err)
		}
	}
}

func TestV28ExactPaidReplayDoesNotRequireCurrentInvoiceBeforeV1(t *testing.T) {
	anchor, observed, _, _ := exactPaidReplayFixtureV1(t, "replay-expired", func(fields *exactPaidGenerationPlanFieldsV1) {
		fields.InvoiceBefore.Status = "EXPIRED"
		fields.History.PredecessorStatus = "EXPIRED"
	})
	if _, err := validateV28ExactPaidReplayV1(anchor, observed); err != nil {
		t.Fatal(err)
	}
	typeOf := reflect.TypeOf(exactPaidReplayObservationV1{})
	if _, exists := typeOf.FieldByName("InvoiceBefore"); exists {
		t.Fatal("current replay observation acquired a nonexistent InvoiceBefore row")
	}
}

func TestV28ExactPaidReplayRejectsMissingDuplicateAndPartialGenerationV1(t *testing.T) {
	tests := map[string]func(*exactPaidReplayObservationV1){
		"receipt missing": func(value *exactPaidReplayObservationV1) { value.Receipts = nil },
		"receipt duplicate": func(value *exactPaidReplayObservationV1) {
			value.Receipts = append(value.Receipts, value.Receipts[0])
		},
		"invoice missing": func(value *exactPaidReplayObservationV1) { value.PaidInvoices = nil },
		"invoice duplicate": func(value *exactPaidReplayObservationV1) {
			value.PaidInvoices = append(value.PaidInvoices, value.PaidInvoices[0])
		},
		"allocation missing": func(value *exactPaidReplayObservationV1) { value.Allocations = nil },
		"allocation duplicate": func(value *exactPaidReplayObservationV1) {
			value.Allocations = append(value.Allocations, value.Allocations[0])
		},
		"history missing": func(value *exactPaidReplayObservationV1) { value.HistorySets = nil },
		"history duplicate": func(value *exactPaidReplayObservationV1) {
			value.HistorySets = append(value.HistorySets, value.HistorySets[0])
		},
		"outbox missing": func(value *exactPaidReplayObservationV1) { value.OutboxSets = nil },
		"outbox duplicate": func(value *exactPaidReplayObservationV1) {
			value.OutboxSets = append(value.OutboxSets, value.OutboxSets[0])
		},
		"hold missing": func(value *exactPaidReplayObservationV1) { value.HoldCreations = nil },
		"hold duplicate": func(value *exactPaidReplayObservationV1) {
			value.HoldCreations = append(value.HoldCreations, value.HoldCreations[0])
		},
		"ack missing": func(value *exactPaidReplayObservationV1) { value.Acknowledgments = nil },
		"ack duplicate": func(value *exactPaidReplayObservationV1) {
			value.Acknowledgments = append(value.Acknowledgments, value.Acknowledgments[0])
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			anchor, observed, _, _ := exactPaidReplayFixtureV1(t, "cardinality-"+strings.ReplaceAll(name, " ", "-"), nil)
			mutate(&observed)
			if _, err := validateV28ExactPaidReplayV1(anchor, observed); !errors.Is(err, errExactPaidReplayConformanceV1) {
				t.Fatalf("error = %v; want replay invariant", err)
			}
		})
	}
}

func TestV28ExactPaidReplayRejectsAuthorityGenerationReceiptAndAckDriftV1(t *testing.T) {
	tests := map[string]func(*exactPaidSealedAuthorityAnchorV1, *exactPaidReplayObservationV1){
		"zero anchor": func(anchor *exactPaidSealedAuthorityAnchorV1, _ *exactPaidReplayObservationV1) {
			*anchor = exactPaidSealedAuthorityAnchorV1{}
		},
		"invoice state": func(_ *exactPaidSealedAuthorityAnchorV1, value *exactPaidReplayObservationV1) {
			value.PaidInvoices[0].Status = "CONFIRMING"
		},
		"invoice version": func(_ *exactPaidSealedAuthorityAnchorV1, value *exactPaidReplayObservationV1) {
			value.PaidInvoices[0].InvoiceVersion++
		},
		"allocation": func(_ *exactPaidSealedAuthorityAnchorV1, value *exactPaidReplayObservationV1) {
			value.Allocations[0].AllocatedAmountAtomic = "2000000"
		},
		"history": func(_ *exactPaidSealedAuthorityAnchorV1, value *exactPaidReplayObservationV1) {
			value.HistorySets[0].AmountAtomic = "2000000"
		},
		"outbox": func(_ *exactPaidSealedAuthorityAnchorV1, value *exactPaidReplayObservationV1) {
			value.OutboxSets[0].TxID = strings.Repeat("7", 64)
		},
		"hold": func(_ *exactPaidSealedAuthorityAnchorV1, value *exactPaidReplayObservationV1) {
			value.HoldCreations[0].OwnerTime = value.HoldCreations[0].OwnerTime.Add(time.Microsecond)
		},
		"receipt": func(_ *exactPaidSealedAuthorityAnchorV1, value *exactPaidReplayObservationV1) {
			fields, _ := value.Receipts[0].FieldsV1()
			fields.PaidOutboxSHA256 = strings.Repeat("9", 64)
			value.Receipts[0], _ = NewExactPaidReceiptV1(fields)
		},
		"ack outbox": func(_ *exactPaidSealedAuthorityAnchorV1, value *exactPaidReplayObservationV1) {
			value.Acknowledgments[0].OutboxID = "consumer.outbox.other"
		},
		"ack effect": func(_ *exactPaidSealedAuthorityAnchorV1, value *exactPaidReplayObservationV1) {
			value.Acknowledgments[0].EffectID = strings.Repeat("9", 64)
		},
		"ack receipt": func(_ *exactPaidSealedAuthorityAnchorV1, value *exactPaidReplayObservationV1) {
			value.Acknowledgments[0].ReceiptSHA256 = strings.Repeat("9", 64)
		},
		"ack time": func(_ *exactPaidSealedAuthorityAnchorV1, value *exactPaidReplayObservationV1) {
			value.Acknowledgments[0].AcknowledgedAt = value.Acknowledgments[0].AcknowledgedAt.Add(time.Microsecond)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			anchor, observed, _, _ := exactPaidReplayFixtureV1(t, "drift-"+strings.ReplaceAll(name, " ", "-"), nil)
			mutate(&anchor, &observed)
			if _, err := validateV28ExactPaidReplayV1(anchor, observed); !errors.Is(err, errExactPaidReplayConformanceV1) {
				t.Fatalf("error = %v; want replay invariant", err)
			}
		})
	}
}

func TestV28ExactPaidReplaySurfaceExcludesMutableDeliveryAndMutationAuthorityV1(t *testing.T) {
	observation := reflect.TypeOf(exactPaidReplayObservationV1{})
	for _, forbidden := range []string{
		"InvoiceBefore", "State", "AttemptCount", "AvailableAt", "LockedBy", "LockedUntil",
		"LastError", "PublishedAt", "Decision", "Digest", "SQL", "Callback",
	} {
		if _, exists := observation.FieldByName(forbidden); exists {
			t.Fatalf("mutable or authority field escaped into replay observation: %s", forbidden)
		}
	}
	result := reflect.TypeOf(exactPaidReplayResultV1{})
	want := []string{"receiptRaw", "receiptSHA256", "commitRequired", "writeOrder"}
	if result.NumField() != len(want) {
		t.Fatalf("result fields = %d; want %d", result.NumField(), len(want))
	}
	for index, name := range want {
		if result.Field(index).Name != name {
			t.Fatalf("result field %d = %s; want %s", index, result.Field(index).Name, name)
		}
	}
}

func exactPaidReplayFixtureV1(
	t *testing.T,
	suffix string,
	mutate func(*exactPaidGenerationPlanFieldsV1),
) (exactPaidSealedAuthorityAnchorV1, exactPaidReplayObservationV1, []byte, string) {
	t.Helper()
	fields := exactPaidGenerationPlanFixtureV1(t)
	if mutate != nil {
		mutate(&fields)
	}
	business := exactPaidGenerationBusinessFieldsFromPlanV1(fields)
	anchor := exactPaidSealedAuthorityFixtureV1(t, suffix, business)
	mapped, err := mapV28ExactPaidSealedEffectInvoiceV1(business, anchor)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := buildV28ExactPaidGenerationPlanV1(mapped)
	if err != nil {
		t.Fatal(err)
	}
	receiptFields, err := plan.Receipt.FieldsV1()
	if err != nil {
		t.Fatal(err)
	}
	receiptRaw, err := plan.Receipt.CanonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	receiptSHA, err := plan.Receipt.SHA256V1()
	if err != nil {
		t.Fatal(err)
	}
	ackTime, err := time.Parse(exactPaidReceiptTimeLayoutV1, receiptFields.PaidAt)
	if err != nil {
		t.Fatal(err)
	}
	return anchor, exactPaidReplayObservationV1{
		Receipts:      []ExactPaidReceiptV1{plan.Receipt},
		PaidInvoices:  []schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{mapped.InvoicePaid},
		Allocations:   []schema56projection.Allocation{mapped.Allocation},
		HistorySets:   []schema56projection.ExactPaidHistorySetFieldsV1{mapped.History},
		OutboxSets:    []schema56projection.ExactPaidOutboxSetFieldsV1{mapped.Outbox},
		HoldCreations: []schema56projection.ExactPaidHoldCreationFieldsV1{mapped.Hold},
		Acknowledgments: []exactPaidReplayAcknowledgementV1{{
			OutboxID: receiptFields.ProtectedConsumerOutboxID, EffectID: receiptFields.EffectID,
			ReceiptSHA256: receiptSHA, AcknowledgedAt: ackTime,
		}},
	}, receiptRaw, receiptSHA
}
