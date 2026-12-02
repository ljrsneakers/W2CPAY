package schema56projection

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	invoiceIDText     = "018f1234-5678-7abc-8def-0123456789ab"
	allocationIDText  = "018f1234-5678-7abc-8def-0123456789ac"
	transactionIDText = "018f1234-5678-7abc-8def-0123456789ad"
)

func TestAllocationSetV3Golden(t *testing.T) {
	allocation := validV3Allocation()
	encoded, err := EncodeAllocationSet(AllocationSet{
		InvoiceID:   mustUUID(invoiceIDText),
		Allocations: []Allocation{allocation},
	})
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := normalizeAllocation(mustUUID(invoiceIDText), allocation)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(encodeAllocationRow(normalized)), 483; got != want {
		t.Fatalf("row preimage length = %d; want %d", got, want)
	}
	if got, want := hex.EncodeToString(encoded.RowDigests[0][:]), "d63b81897623e6076bdc8dcfa44c6361aa2ef57adf163f28e52bdffc440e9eb4"; got != want {
		t.Fatalf("row digest = %s; want %s", got, want)
	}
	if got, want := len(encoded.Preimage), 113; got != want {
		t.Fatalf("set preimage length = %d; want %d", got, want)
	}
	if got, want := hex.EncodeToString(encoded.Digest[:]), "b96948d8d1f727daa442e1b038020e018bc992cc20be0897dff64befdc3d1714"; got != want {
		t.Fatalf("set digest = %s; want %s", got, want)
	}
}

func TestEmptyAllocationSetGolden(t *testing.T) {
	encoded, err := EncodeAllocationSet(AllocationSet{InvoiceID: mustUUID(invoiceIDText)})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(encoded.Preimage), 77; got != want {
		t.Fatalf("empty preimage length = %d; want %d", got, want)
	}
	if got, want := hex.EncodeToString(encoded.Digest[:]), "b5236bb17040857e5dd27745cb4597bd0c3929a4bc26fd98f7fde8374e293e36"; got != want {
		t.Fatalf("empty digest = %s; want %s", got, want)
	}
}

func TestLegacyV28ExactPaidAllocationGolden(t *testing.T) {
	allocation := validV1Allocation()
	allocation.ConfirmedAt = allocation.CreatedAt
	encoded, err := EncodeLegacyV28ExactPaidAllocationV1(allocation)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(encoded.Preimage), 379; got != want {
		t.Fatalf("row preimage length = %d; want %d", got, want)
	}
	if got, want := hex.EncodeToString(encoded.Digest[:]), "7e64ed011b5d123b9a8bb045f2a5d2a9d654fe45375780e426167e4d9df20516"; got != want {
		t.Fatalf("row digest = %s; want %s", got, want)
	}

	set, err := EncodeAllocationSet(AllocationSet{
		InvoiceID:   allocation.InvoiceID,
		Allocations: []Allocation{allocation},
	})
	if err != nil {
		t.Fatal(err)
	}
	if set.RowDigests[0] != encoded.Digest {
		t.Fatal("strict V28 row digest drifted from the frozen Freeze-C row codec")
	}
}

func TestLegacyV28ExactPaidAllocationRejectsWiderLegacyShapes(t *testing.T) {
	valid := validV1Allocation()
	valid.ConfirmedAt = valid.CreatedAt
	tests := []struct {
		name   string
		change func(*Allocation)
	}{
		{"non-TRON network", func(value *Allocation) { value.Network = "ETH" }},
		{"different owner clocks", func(value *Allocation) { value.ConfirmedAt = value.CreatedAt.Add(time.Microsecond) }},
		{"cumulative contract", func(value *Allocation) { *value = validV3Allocation() }},
		{"missing discovery batch", func(value *Allocation) { value.DiscoveryBatchID = OptionalUUID{} }},
		{"missing match evidence", func(value *Allocation) { value.MatchEvidenceSHA256 = OptionalDigest{} }},
		{"invalid invoice", func(value *Allocation) { value.InvoiceID = UUID{} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := valid
			test.change(&candidate)
			if _, err := EncodeLegacyV28ExactPaidAllocationV1(candidate); !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func TestAllocationSetSortsMixedContractsWithoutMutatingInput(t *testing.T) {
	v2 := validV3Allocation()
	v1 := validV1Allocation()
	input := []Allocation{v1, v2}
	first, err := EncodeAllocationSet(AllocationSet{InvoiceID: mustUUID(invoiceIDText), Allocations: input})
	if err != nil {
		t.Fatal(err)
	}
	second, err := EncodeAllocationSet(AllocationSet{InvoiceID: mustUUID(invoiceIDText), Allocations: []Allocation{v2, v1}})
	if err != nil {
		t.Fatal(err)
	}
	if first.Digest != second.Digest || first.SortedAllocations[0].TxID != v2.TxID {
		t.Fatal("canonical set order depends on input order")
	}
	if input[0].ID != v1.ID {
		t.Fatal("encoder mutated caller allocation order")
	}
}

func TestAllocationProjectionRejectsMalformedTopology(t *testing.T) {
	valid := validV3Allocation()
	tests := []struct {
		name   string
		change func(*Allocation)
	}{
		{"wrong invoice", func(value *Allocation) { value.InvoiceID = mustUUID("018f1234-5678-7abc-8def-0123456789ff") }},
		{"lowercase network", func(value *Allocation) { value.Network = "tron" }},
		{"uppercase txid", func(value *Allocation) { value.TxID = strings.Repeat("A", 64) }},
		{"negative event", func(value *Allocation) { value.EventIndex = -1 }},
		{"amount mismatch", func(value *Allocation) { value.TransactionAmountAtomic = "999999" }},
		{"leading zero", func(value *Allocation) { value.AllocatedAmountAtomic, value.TransactionAmountAtomic = "010", "010" }},
		{"submicrosecond time", func(value *Allocation) { value.ConfirmedAt = value.ConfirmedAt.Add(time.Nanosecond) }},
		{"V3 discovery batch", func(value *Allocation) {
			value.DiscoveryBatchID = OptionalUUID{Value: mustUUID("018f1234-5678-7abc-8def-0123456789b1"), Valid: true}
		}},
		{"V3 provenance mismatch", func(value *Allocation) {
			value.DiscoveryProvenanceTransactionID.Value = mustUUID("018f1234-5678-7abc-8def-0123456789b1")
		}},
		{"V2 match evidence", func(value *Allocation) {
			value.MatchEvidenceSHA256 = OptionalDigest{Value: digestSequence(1), Valid: true}
		}},
		{"hidden optional UUID", func(value *Allocation) {
			value.DiscoveryBatchID = OptionalUUID{Value: mustUUID("018f1234-5678-7abc-8def-0123456789b1")}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := valid
			test.change(&candidate)
			_, err := EncodeAllocationSet(AllocationSet{InvoiceID: mustUUID(invoiceIDText), Allocations: []Allocation{candidate}})
			if !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func TestAllocationSetRejectsDuplicateMoneyIdentity(t *testing.T) {
	first := validV3Allocation()
	duplicateEvent := first
	duplicateEvent.ID = mustUUID("018f1234-5678-7abc-8def-0123456789b5")

	duplicateAllocationID := validV1Allocation()
	duplicateAllocationID.ID = first.ID

	duplicateTransactionID := validV1Allocation()
	duplicateTransactionID.BlockchainTransactionID = first.BlockchainTransactionID

	tests := []struct {
		name       string
		allocation Allocation
	}{
		{name: "event", allocation: duplicateEvent},
		{name: "allocation id across events", allocation: duplicateAllocationID},
		{name: "transaction id across events", allocation: duplicateTransactionID},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := EncodeAllocationSet(AllocationSet{
				InvoiceID:   mustUUID(invoiceIDText),
				Allocations: []Allocation{first, test.allocation},
			})
			if !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("duplicate identity error = %v", err)
			}
		})
	}
}

func TestAllocationProjectionAcceptsNumeric78(t *testing.T) {
	allocation := validV3Allocation()
	allocation.AllocatedAmountAtomic = strings.Repeat("9", 78)
	allocation.TransactionAmountAtomic = allocation.AllocatedAmountAtomic
	if _, err := EncodeAllocationSet(AllocationSet{
		InvoiceID:   mustUUID(invoiceIDText),
		Allocations: []Allocation{allocation},
	}); err != nil {
		t.Fatal(err)
	}
}

func validV3Allocation() Allocation {
	return Allocation{
		ID:                               mustUUID(allocationIDText),
		InvoiceID:                        mustUUID(invoiceIDText),
		BlockchainTransactionID:          mustUUID(transactionIDText),
		Network:                          "TRON",
		TxID:                             strings.Repeat("11", 32),
		EventIndex:                       3,
		AllocatedAmountAtomic:            "1000000",
		TransactionAmountAtomic:          "1000000",
		MatchMethod:                      "CUMULATIVE_ATOMIC",
		Status:                           "CONFIRMED",
		MatchContractVersion:             2,
		ReservationID:                    mustUUID("018f1234-5678-7abc-8def-0123456789ae"),
		FinalityDecisionID:               mustUUID("018f1234-5678-7abc-8def-0123456789af"),
		WalletComplianceCheckID:          mustUUID("018f1234-5678-7abc-8def-0123456789b0"),
		ConfirmedAt:                      time.UnixMicro(1_700_000_000_123_456).UTC(),
		AllocationSequence:               OptionalInt64{Value: 7, Valid: true},
		EligibilityClass:                 OptionalText{Value: "IN_WINDOW", Valid: true},
		IdempotencyKeySHA256:             OptionalDigest{Value: digestSequence(0), Valid: true},
		CumulativeEvidenceSHA256:         OptionalDigest{Value: digestSequence(32), Valid: true},
		DiscoveryEvidenceVersion:         OptionalInt16{Value: 3, Valid: true},
		DiscoveryProvenanceTransactionID: OptionalUUID{Value: mustUUID(transactionIDText), Valid: true},
		DiscoveryAggregationID:           OptionalUUID{Value: mustUUID("018f1234-5678-7abc-8def-0123456789b2"), Valid: true},
		DiscoveryPromotionID:             OptionalUUID{Value: mustUUID("018f1234-5678-7abc-8def-0123456789b3"), Valid: true},
		ActivationAttestationID:          OptionalUUID{Value: mustUUID("018f1234-5678-7abc-8def-0123456789b4"), Valid: true},
		CreatedAt:                        time.UnixMicro(1_700_000_000_000_000).UTC(),
	}
}

func validV1Allocation() Allocation {
	value := validV3Allocation()
	value.ID = mustUUID("018f1234-5678-7abc-8def-0123456789b5")
	value.BlockchainTransactionID = mustUUID("018f1234-5678-7abc-8def-0123456789b6")
	value.TxID = strings.Repeat("22", 32)
	value.EventIndex = 4
	value.MatchMethod = "EXACT_AMOUNT"
	value.MatchContractVersion = 1
	value.DiscoveryBatchID = OptionalUUID{Value: mustUUID("018f1234-5678-7abc-8def-0123456789b7"), Valid: true}
	value.MatchEvidenceSHA256 = OptionalDigest{Value: digestSequence(64), Valid: true}
	value.AllocationSequence = OptionalInt64{}
	value.EligibilityClass = OptionalText{}
	value.IdempotencyKeySHA256 = OptionalDigest{}
	value.CumulativeEvidenceSHA256 = OptionalDigest{}
	value.DiscoveryEvidenceVersion = OptionalInt16{}
	value.DiscoveryProvenanceTransactionID = OptionalUUID{}
	value.DiscoveryAggregationID = OptionalUUID{}
	value.DiscoveryPromotionID = OptionalUUID{}
	value.ActivationAttestationID = OptionalUUID{}
	return value
}

func mustUUID(value string) UUID {
	compact := strings.ReplaceAll(value, "-", "")
	decoded, err := hex.DecodeString(compact)
	if err != nil || len(decoded) != 16 {
		panic("invalid test UUID")
	}
	var id UUID
	copy(id[:], decoded)
	return id
}

func digestSequence(start byte) Digest {
	var digest Digest
	for index := range digest {
		digest[index] = start + byte(index)
	}
	return digest
}
