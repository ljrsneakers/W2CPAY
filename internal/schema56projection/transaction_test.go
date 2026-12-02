package schema56projection

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTransactionSetV3Golden(t *testing.T) {
	allocation := validV3Allocation()
	fact := validTransactionFact(allocation)
	encoded, err := EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{
			InvoiceID:   mustUUID(invoiceIDText),
			Allocations: []Allocation{allocation},
		},
		Facts: []TransactionFact{fact},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := encoded.AllocationSet.Digest, digestFromHex(t, "b96948d8d1f727daa442e1b038020e018bc992cc20be0897dff64befdc3d1714"); got != want {
		t.Fatalf("allocation set digest = %x; want %x", got, want)
	}
	if got, want := len(encoded.FactPreimages[0]), 293; got != want {
		t.Fatalf("fact preimage length = %d; want %d; digest=%x", got, want, encoded.FactDigests[0])
	}
	if got, want := hex.EncodeToString(encoded.FactDigests[0][:]), "85a9eca350e810f7d767ca0124618840a107ba45c6bb2e8976b07e3a216024c2"; got != want {
		t.Fatalf("fact digest = %s; want %s", got, want)
	}
	if got, want := len(encoded.Preimage), 172; got != want {
		t.Fatalf("set preimage length = %d; want %d; digest=%x", got, want, encoded.Digest)
	}
	if got, want := hex.EncodeToString(encoded.Digest[:]), "3f0c8795a610bc486641fa77601a6f2ffc784a3d9b79bc0c13ecf13db3adbbcc"; got != want {
		t.Fatalf("set digest = %s; want %s", got, want)
	}
	if encoded.ReceivedAmountAtomic != "1000000" || encoded.ConfirmedAmountAtomic != "1000000" {
		t.Fatalf("derived totals = %q/%q", encoded.ReceivedAmountAtomic, encoded.ConfirmedAmountAtomic)
	}
}

func TestEmptyTransactionSetGolden(t *testing.T) {
	encoded, err := EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{InvoiceID: mustUUID(invoiceIDText)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if encoded.AllocationSet.Digest != digestFromHex(t, "b5236bb17040857e5dd27745cb4597bd0c3929a4bc26fd98f7fde8374e293e36") {
		t.Fatalf("empty AllocationSet digest = %x", encoded.AllocationSet.Digest)
	}
	if encoded.ReceivedAmountAtomic != "0" || encoded.ConfirmedAmountAtomic != "0" {
		t.Fatalf("empty totals = %q/%q", encoded.ReceivedAmountAtomic, encoded.ConfirmedAmountAtomic)
	}
	if got, want := len(encoded.Preimage), 124; got != want {
		t.Fatalf("empty set preimage length = %d; want %d; digest=%x", got, want, encoded.Digest)
	}
	if got, want := hex.EncodeToString(encoded.Digest[:]), "c294b5deabff74f2b47da5a97463d04febc623d57ef6720d5f6aea7b0389efd6"; got != want {
		t.Fatalf("empty set digest = %s; want %s", got, want)
	}
}

func TestTransactionSetSortsMixedV1V2WithoutMutatingInput(t *testing.T) {
	v2 := validV3Allocation()
	v1 := validV1Allocation()
	v2Fact := validTransactionFact(v2)
	v1Fact := validTransactionFact(v1)
	v1Fact.BlockNumber++
	v1Fact.BlockHash = strings.Repeat("44", 32)

	allocations := []Allocation{v1, v2}
	facts := []TransactionFact{v1Fact, v2Fact}
	first, err := EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{InvoiceID: mustUUID(invoiceIDText), Allocations: allocations},
		Facts:       facts,
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{InvoiceID: mustUUID(invoiceIDText), Allocations: []Allocation{v2, v1}},
		Facts:       []TransactionFact{v2Fact, v1Fact},
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Digest != second.Digest || first.SortedFacts[0].AllocationID != v2.ID {
		t.Fatal("canonical transaction order depends on caller order")
	}
	if allocations[0].ID != v1.ID || facts[0].AllocationID != v1.ID {
		t.Fatal("encoder mutated caller order")
	}
	if first.ReceivedAmountAtomic != "2000000" || first.ConfirmedAmountAtomic != "2000000" {
		t.Fatalf("mixed totals = %q/%q", first.ReceivedAmountAtomic, first.ConfirmedAmountAtomic)
	}
}

func TestTransactionSetAcceptsSameTransactionDifferentEvents(t *testing.T) {
	first := validV3Allocation()
	second := first
	second.ID = mustUUID("018f1234-5678-7abc-8def-0123456789b5")
	second.BlockchainTransactionID = mustUUID("018f1234-5678-7abc-8def-0123456789b6")
	second.DiscoveryProvenanceTransactionID = OptionalUUID{
		Value: second.BlockchainTransactionID,
		Valid: true,
	}
	second.EventIndex = first.EventIndex + 1
	firstFact := validTransactionFact(first)
	secondFact := validTransactionFact(second)

	encoded, err := EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{
			InvoiceID:   mustUUID(invoiceIDText),
			Allocations: []Allocation{second, first},
		},
		Facts: []TransactionFact{secondFact, firstFact},
	})
	if err != nil {
		t.Fatal(err)
	}
	if encoded.SortedFacts[0].AllocationID != first.ID || encoded.SortedFacts[1].AllocationID != second.ID {
		t.Fatal("same-transaction events were not ordered by event index")
	}
}

func TestTransactionSetAcceptsSameAmountDifferentTransactions(t *testing.T) {
	first := validV3Allocation()
	second := validV1Allocation()
	if first.AllocatedAmountAtomic != second.AllocatedAmountAtomic || first.TxID == second.TxID {
		t.Fatal("invalid test fixture")
	}
	_, err := EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{
			InvoiceID:   mustUUID(invoiceIDText),
			Allocations: []Allocation{first, second},
		},
		Facts: []TransactionFact{validTransactionFact(first), validTransactionFact(second)},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTransactionSetRejectsFactAllocationMisalignment(t *testing.T) {
	allocation := validV3Allocation()
	fact := validTransactionFact(allocation)
	tests := []struct {
		name  string
		facts []TransactionFact
	}{
		{"empty", nil},
		{"duplicate", []TransactionFact{fact, fact}},
		{"unknown allocation", []TransactionFact{{
			AllocationID:   mustUUID("018f1234-5678-7abc-8def-0123456789ff"),
			BlockNumber:    fact.BlockNumber,
			BlockHash:      fact.BlockHash,
			BlockTimestamp: fact.BlockTimestamp,
		}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := EncodeTransactionSet(TransactionSet{
				Allocations: AllocationSet{
					InvoiceID:   mustUUID(invoiceIDText),
					Allocations: []Allocation{allocation},
				},
				Facts: test.facts,
			})
			if !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func TestTransactionSetRejectsDuplicateFact(t *testing.T) {
	first := validV3Allocation()
	second := validV1Allocation()
	duplicate := validTransactionFact(first)
	_, err := EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{
			InvoiceID:   mustUUID(invoiceIDText),
			Allocations: []Allocation{first, second},
		},
		Facts: []TransactionFact{duplicate, duplicate},
	})
	if !errors.Is(err, ErrInvalidProjection) {
		t.Fatalf("error = %v; want ErrInvalidProjection", err)
	}
}

func TestTransactionProjectionMutationsChangeDigest(t *testing.T) {
	base := validV3Allocation()
	baseFact := validTransactionFact(base)
	encode := func(t *testing.T, allocation Allocation, fact TransactionFact) TransactionSetEncoding {
		t.Helper()
		encoded, err := EncodeTransactionSet(TransactionSet{
			Allocations: AllocationSet{
				InvoiceID:   mustUUID(invoiceIDText),
				Allocations: []Allocation{allocation},
			},
			Facts: []TransactionFact{fact},
		})
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	original := encode(t, base, baseFact)

	blockMutation := baseFact
	blockMutation.BlockHash = strings.Repeat("34", 32)
	if mutated := encode(t, base, blockMutation); mutated.Digest == original.Digest || mutated.FactDigests[0] == original.FactDigests[0] {
		t.Fatal("block-location mutation did not change fact and set digests")
	}

	allocationMutation := base
	allocationMutation.WalletComplianceCheckID = mustUUID("018f1234-5678-7abc-8def-0123456789c0")
	if mutated := encode(t, allocationMutation, baseFact); mutated.AllocationSet.Digest == original.AllocationSet.Digest || mutated.FactDigests[0] == original.FactDigests[0] {
		t.Fatal("Allocation row mutation was not transitively bound into TransactionFact")
	}
}

func TestTransactionProjectionAcceptsNumeric78AndRejectsSumOverflow(t *testing.T) {
	allocation := validV3Allocation()
	allocation.AllocatedAmountAtomic = strings.Repeat("9", 78)
	allocation.TransactionAmountAtomic = allocation.AllocatedAmountAtomic
	encoded, err := EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{
			InvoiceID:   mustUUID(invoiceIDText),
			Allocations: []Allocation{allocation},
		},
		Facts: []TransactionFact{validTransactionFact(allocation)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if encoded.ReceivedAmountAtomic != allocation.AllocatedAmountAtomic {
		t.Fatalf("78-digit total = %q", encoded.ReceivedAmountAtomic)
	}

	second := validV1Allocation()
	second.AllocatedAmountAtomic = allocation.AllocatedAmountAtomic
	second.TransactionAmountAtomic = allocation.AllocatedAmountAtomic
	_, err = EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{
			InvoiceID:   mustUUID(invoiceIDText),
			Allocations: []Allocation{allocation, second},
		},
		Facts: []TransactionFact{validTransactionFact(allocation), validTransactionFact(second)},
	})
	if !errors.Is(err, ErrInvalidProjection) {
		t.Fatalf("overflow error = %v; want ErrInvalidProjection", err)
	}
}

func TestTransactionProjectionRejectsInvalidBlockReceipt(t *testing.T) {
	allocation := validV3Allocation()
	valid := validTransactionFact(allocation)
	tests := []struct {
		name   string
		change func(*TransactionFact)
	}{
		{"zero block", func(value *TransactionFact) { value.BlockNumber = 0 }},
		{"negative block", func(value *TransactionFact) { value.BlockNumber = -1 }},
		{"uppercase hash", func(value *TransactionFact) { value.BlockHash = strings.Repeat("A", 64) }},
		{"short hash", func(value *TransactionFact) { value.BlockHash = strings.Repeat("a", 62) }},
		{"zero hash", func(value *TransactionFact) { value.BlockHash = strings.Repeat("0", 64) }},
		{"zero timestamp", func(value *TransactionFact) { value.BlockTimestamp = time.Time{} }},
		{"submicrosecond timestamp", func(value *TransactionFact) { value.BlockTimestamp = value.BlockTimestamp.Add(time.Nanosecond) }},
		{"after confirmed", func(value *TransactionFact) { value.BlockTimestamp = allocation.ConfirmedAt.Add(time.Microsecond) }},
		{"invalid allocation", func(value *TransactionFact) { value.AllocationID = UUID{} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fact := valid
			test.change(&fact)
			_, err := EncodeTransactionSet(TransactionSet{
				Allocations: AllocationSet{
					InvoiceID:   mustUUID(invoiceIDText),
					Allocations: []Allocation{allocation},
				},
				Facts: []TransactionFact{fact},
			})
			if !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func TestTransactionProjectionNormalizesTimestampZone(t *testing.T) {
	allocation := validV3Allocation()
	fact := validTransactionFact(allocation)
	utc, err := EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{InvoiceID: allocation.InvoiceID, Allocations: []Allocation{allocation}},
		Facts:       []TransactionFact{fact},
	})
	if err != nil {
		t.Fatal(err)
	}
	zone := time.FixedZone("fixture", 8*60*60)
	fact.BlockTimestamp = fact.BlockTimestamp.In(zone)
	offset, err := EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{InvoiceID: allocation.InvoiceID, Allocations: []Allocation{allocation}},
		Facts:       []TransactionFact{fact},
	})
	if err != nil {
		t.Fatal(err)
	}
	if offset.Digest != utc.Digest || offset.SortedFacts[0].BlockTimestamp.Location() != time.UTC {
		t.Fatal("equivalent timestamp zones did not produce one UTC projection")
	}
}

func TestTransactionSetRejectsInvalidAllocationTopology(t *testing.T) {
	allocation := validV3Allocation()
	allocation.TransactionAmountAtomic = "999999"
	_, err := EncodeTransactionSet(TransactionSet{
		Allocations: AllocationSet{InvoiceID: allocation.InvoiceID, Allocations: []Allocation{allocation}},
		Facts:       []TransactionFact{validTransactionFact(allocation)},
	})
	if !errors.Is(err, ErrInvalidProjection) {
		t.Fatalf("error = %v; want ErrInvalidProjection", err)
	}
}

func validTransactionFact(allocation Allocation) TransactionFact {
	return TransactionFact{
		AllocationID:   allocation.ID,
		BlockNumber:    65_432_100,
		BlockHash:      strings.Repeat("33", 32),
		BlockTimestamp: time.UnixMicro(1_700_000_000_100_000).UTC(),
	}
}

func digestFromHex(t *testing.T, value string) Digest {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != len(Digest{}) {
		t.Fatal("invalid digest fixture")
	}
	var digest Digest
	copy(digest[:], decoded)
	return digest
}
