package paidkeyset

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const (
	testInvoiceID   = "018f1234-5678-7abc-8def-0123456789ab"
	testAllocationA = "018f1234-5678-7abc-8def-0123456789ac"
	testAllocationB = "018f1234-5678-7abc-8def-0123456789ad"
)

func TestEncodeGoldenVectorAndCanonicalOrder(t *testing.T) {
	generation := Generation{
		InvoiceID:             testInvoiceID,
		PaidInvoiceVersion:    7,
		ConfirmedAmountAtomic: "100",
		Allocations: []Allocation{
			{AllocationID: testAllocationB, Network: "TRON", TxID: strings.Repeat("f", 64), EventIndex: 1, AmountAtomic: "60"},
			{AllocationID: testAllocationA, Network: "TRON", TxID: strings.Repeat("0", 64), EventIndex: 0, AmountAtomic: "40"},
		},
	}
	encoded, err := Encode(generation)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(encoded.Preimage), 254; got != want {
		t.Fatalf("preimage length = %d; want %d", got, want)
	}
	if got, want := hex.EncodeToString(encoded.Digest[:]), "03832d50f14565750f3e22964cab87ddad52cbd2ef48580c021181ed46aba559"; got != want {
		t.Fatalf("digest = %s; want %s", got, want)
	}
	if encoded.SortedAllocations[0].AllocationID != testAllocationA ||
		generation.Allocations[0].AllocationID != testAllocationB {
		t.Fatal("canonical encoding did not sort a copy of the input")
	}

	replay, err := Encode(Generation{
		InvoiceID:             generation.InvoiceID,
		PaidInvoiceVersion:    generation.PaidInvoiceVersion,
		ConfirmedAmountAtomic: generation.ConfirmedAmountAtomic,
		Allocations: []Allocation{
			generation.Allocations[1], generation.Allocations[0],
		},
	})
	if err != nil || replay.Digest != encoded.Digest {
		t.Fatalf("input order changed canonical digest: digest=%x error=%v", replay.Digest, err)
	}
}

func TestEncodeAcceptsNumeric78AndStaysWithinPreimageBudget(t *testing.T) {
	amount := strings.Repeat("9", 78)
	allocations := make([]Allocation, MaxAllocationKeys)
	for index := range allocations {
		allocations[index] = Allocation{
			AllocationID: fmt.Sprintf("018f1234-5678-7abc-8def-%012x", index+1),
			Network:      "ABCDEFGHIJKLMNOPQRST",
			TxID:         fmt.Sprintf("%064x", index+1),
			EventIndex:   int32(index),
			AmountAtomic: "1",
		}
	}
	encoded, err := Encode(Generation{
		InvoiceID:             testInvoiceID,
		PaidInvoiceVersion:    1,
		Allocations:           allocations,
		ConfirmedAmountAtomic: fmt.Sprintf("%d", MaxAllocationKeys),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded.Preimage) > MaxPreimageBytes {
		t.Fatalf("preimage length = %d; budget = %d", len(encoded.Preimage), MaxPreimageBytes)
	}

	single, err := Encode(Generation{
		InvoiceID:             testInvoiceID,
		PaidInvoiceVersion:    1,
		ConfirmedAmountAtomic: amount,
		Allocations: []Allocation{{
			AllocationID: testAllocationA,
			Network:      "TRON",
			TxID:         strings.Repeat("a", 64),
			EventIndex:   0,
			AmountAtomic: amount,
		}},
	})
	if err != nil || len(single.Preimage) == 0 {
		t.Fatalf("numeric(78,0) generation rejected: encoding=%+v error=%v", single, err)
	}
}

func TestEncodeRejectsMalformedAndConflictingSets(t *testing.T) {
	valid := Allocation{AllocationID: testAllocationA, Network: "TRON", TxID: strings.Repeat("a", 64), EventIndex: 0, AmountAtomic: "1"}
	tests := []struct {
		name       string
		generation Generation
	}{
		{"noncanonical invoice UUID", Generation{InvoiceID: strings.ToUpper(testInvoiceID), PaidInvoiceVersion: 1, Allocations: []Allocation{valid}, ConfirmedAmountAtomic: "1"}},
		{"lowercase network", Generation{InvoiceID: testInvoiceID, PaidInvoiceVersion: 1, Allocations: []Allocation{replace(valid, func(value *Allocation) { value.Network = "tron" })}, ConfirmedAmountAtomic: "1"}},
		{"uppercase txid", Generation{InvoiceID: testInvoiceID, PaidInvoiceVersion: 1, Allocations: []Allocation{replace(valid, func(value *Allocation) { value.TxID = strings.Repeat("A", 64) })}, ConfirmedAmountAtomic: "1"}},
		{"negative event", Generation{InvoiceID: testInvoiceID, PaidInvoiceVersion: 1, Allocations: []Allocation{replace(valid, func(value *Allocation) { value.EventIndex = -1 })}, ConfirmedAmountAtomic: "1"}},
		{"leading zero amount", Generation{InvoiceID: testInvoiceID, PaidInvoiceVersion: 1, Allocations: []Allocation{replace(valid, func(value *Allocation) { value.AmountAtomic = "01" })}, ConfirmedAmountAtomic: "1"}},
		{"sum mismatch", Generation{InvoiceID: testInvoiceID, PaidInvoiceVersion: 1, Allocations: []Allocation{valid}, ConfirmedAmountAtomic: "2"}},
		{"duplicate allocation", Generation{InvoiceID: testInvoiceID, PaidInvoiceVersion: 1, Allocations: []Allocation{valid, valid}, ConfirmedAmountAtomic: "2"}},
		{"duplicate event", Generation{InvoiceID: testInvoiceID, PaidInvoiceVersion: 1, Allocations: []Allocation{valid, replace(valid, func(value *Allocation) { value.AllocationID = testAllocationB })}, ConfirmedAmountAtomic: "2"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Encode(test.generation); !errors.Is(err, ErrInvalidGeneration) {
				t.Fatalf("error = %v; want ErrInvalidGeneration", err)
			}
		})
	}
}

func TestEncodeContainsSetsAboveKeyBudget(t *testing.T) {
	allocations := make([]Allocation, MaxAllocationKeys+1)
	for index := range allocations {
		allocations[index] = Allocation{
			AllocationID: fmt.Sprintf("018f1234-5678-7abc-8def-%012x", index+1),
			Network:      "TRON",
			TxID:         fmt.Sprintf("%064x", index+1),
			EventIndex:   int32(index),
			AmountAtomic: "1",
		}
	}
	_, err := Encode(Generation{
		InvoiceID:             testInvoiceID,
		PaidInvoiceVersion:    1,
		Allocations:           allocations,
		ConfirmedAmountAtomic: fmt.Sprintf("%d", len(allocations)),
	})
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("error = %v; want ErrBudgetExceeded", err)
	}
}

func replace(value Allocation, change func(*Allocation)) Allocation {
	change(&value)
	return value
}
