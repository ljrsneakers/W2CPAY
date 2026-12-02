package schema56projection

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"time"
)

const (
	transactionFactDomainV1 = "W2CPAY_SCHEMA56_TRANSACTION_FACT_PROJECTION_V1\x00"
	transactionSetDomainV1  = "W2CPAY_SCHEMA56_TRANSACTION_SET_PROJECTION_V1\x00"
)

// TransactionFact supplies only the immutable block-location data that is not
// already owned by Allocation. All money identity, amount, contract topology,
// confirmation time and eligibility fields in the encoded fact are derived
// from the matching, fully validated Allocation row. This type is not a full
// successful-transaction or settlement receipt proof.
type TransactionFact struct {
	AllocationID   UUID
	BlockNumber    int64
	BlockHash      string
	BlockTimestamp time.Time
}

// TransactionSet binds one immutable block-location fact to every row in the
// complete AllocationSet. Facts cannot be encoded independently from that
// typed set.
type TransactionSet struct {
	Allocations AllocationSet
	Facts       []TransactionFact
}

// TransactionSetEncoding contains the exact canonical material used by the
// candidate. ReceivedAmountAtomic and ConfirmedAmountAtomic are both computed
// from the complete confirmed Allocation set; callers cannot supply either.
type TransactionSetEncoding struct {
	AllocationSet         AllocationSetEncoding
	SortedFacts           []TransactionFact
	FactPreimages         [][]byte
	FactDigests           []Digest
	ReceivedAmountAtomic  string
	ConfirmedAmountAtomic string
	Preimage              []byte
	Digest                Digest
}

type normalizedTransactionFact struct {
	fact      TransactionFact
	blockHash [32]byte
}

// EncodeTransactionSet validates the complete Allocation Freeze C projection,
// aligns exactly one immutable block location to each Allocation, orders facts
// using the Allocation canonical order, and derives both totals from those
// confirmed rows. Mutable provider/finality observations are intentionally not
// part of this projection. The future owner join and deferred assertions must
// separately prove chain asset, token contract, destination address and
// successful execution before this projection can support a settlement claim.
func EncodeTransactionSet(set TransactionSet) (TransactionSetEncoding, error) {
	allocationEncoding, err := EncodeAllocationSet(set.Allocations)
	if err != nil || len(set.Facts) != len(set.Allocations.Allocations) {
		return TransactionSetEncoding{}, ErrInvalidProjection
	}

	factsByAllocation := make(map[UUID]normalizedTransactionFact, len(set.Facts))
	for _, fact := range set.Facts {
		normalized, normalizeErr := normalizeTransactionFact(fact)
		if normalizeErr != nil {
			return TransactionSetEncoding{}, normalizeErr
		}
		if _, duplicate := factsByAllocation[fact.AllocationID]; duplicate {
			return TransactionSetEncoding{}, ErrInvalidProjection
		}
		factsByAllocation[fact.AllocationID] = normalized
	}

	sortedFacts := make([]TransactionFact, len(allocationEncoding.SortedAllocations))
	factPreimages := make([][]byte, len(sortedFacts))
	factDigests := make([]Digest, len(sortedFacts))
	total := new(big.Int)
	for index, allocation := range allocationEncoding.SortedAllocations {
		normalizedAllocation, normalizeErr := normalizeAllocation(set.Allocations.InvoiceID, allocation)
		if normalizeErr != nil {
			return TransactionSetEncoding{}, normalizeErr
		}
		fact, exists := factsByAllocation[allocation.ID]
		if !exists || allocation.ConfirmedAt.Before(fact.fact.BlockTimestamp) {
			return TransactionSetEncoding{}, ErrInvalidProjection
		}

		factPreimage := encodeTransactionFact(
			set.Allocations.InvoiceID,
			normalizedAllocation,
			allocationEncoding.RowDigests[index],
			fact,
		)
		factPreimages[index] = factPreimage
		factDigests[index] = Digest(sha256.Sum256(factPreimage))
		sortedFacts[index] = fact.fact
		total.Add(total, normalizedAllocation.amount)
		delete(factsByAllocation, allocation.ID)
	}
	if len(factsByAllocation) != 0 {
		return TransactionSetEncoding{}, ErrInvalidProjection
	}

	totalAtomic := total.String()
	if len(totalAtomic) > 78 {
		return TransactionSetEncoding{}, ErrInvalidProjection
	}

	var preimage bytes.Buffer
	writeField(&preimage, []byte(transactionSetDomainV1))
	writeField(&preimage, set.Allocations.InvoiceID[:])
	writeField(&preimage, allocationEncoding.Digest[:])
	writeInt32Field(&preimage, int32(len(factDigests)))
	for _, digest := range factDigests {
		writeField(&preimage, digest[:])
	}
	writeField(&preimage, []byte(totalAtomic))
	writeField(&preimage, []byte(totalAtomic))
	encoded := append([]byte(nil), preimage.Bytes()...)

	return TransactionSetEncoding{
		AllocationSet:         allocationEncoding,
		SortedFacts:           sortedFacts,
		FactPreimages:         factPreimages,
		FactDigests:           factDigests,
		ReceivedAmountAtomic:  totalAtomic,
		ConfirmedAmountAtomic: totalAtomic,
		Preimage:              encoded,
		Digest:                Digest(sha256.Sum256(encoded)),
	}, nil
}

func normalizeTransactionFact(fact TransactionFact) (normalizedTransactionFact, error) {
	if !fact.AllocationID.Valid() || fact.BlockNumber <= 0 ||
		!isLowerHex(fact.BlockHash, 64) || !validTimestamp(fact.BlockTimestamp) {
		return normalizedTransactionFact{}, ErrInvalidProjection
	}
	var blockHash [32]byte
	if _, err := hex.Decode(blockHash[:], []byte(fact.BlockHash)); err != nil {
		return normalizedTransactionFact{}, ErrInvalidProjection
	}
	if blockHash == ([32]byte{}) {
		return normalizedTransactionFact{}, ErrInvalidProjection
	}
	fact.BlockTimestamp = fact.BlockTimestamp.UTC()
	return normalizedTransactionFact{fact: fact, blockHash: blockHash}, nil
}

func encodeTransactionFact(
	invoiceID UUID,
	allocation normalizedAllocation,
	allocationRowDigest Digest,
	fact normalizedTransactionFact,
) []byte {
	value := allocation.allocation
	var preimage bytes.Buffer
	writeField(&preimage, []byte(transactionFactDomainV1))
	writeField(&preimage, invoiceID[:])
	writeField(&preimage, value.ID[:])
	writeField(&preimage, allocationRowDigest[:])
	writeInt16Field(&preimage, value.MatchContractVersion)
	writeField(&preimage, []byte(value.Network))
	writeField(&preimage, allocation.txID[:])
	writeInt32Field(&preimage, value.EventIndex)
	writeField(&preimage, []byte(value.AllocatedAmountAtomic))
	writeInt64Field(&preimage, fact.fact.BlockNumber)
	writeField(&preimage, fact.blockHash[:])
	writeInt64Field(&preimage, fact.fact.BlockTimestamp.UnixMicro())
	writeInt64Field(&preimage, value.ConfirmedAt.UnixMicro())
	writeOptionalInt64(&preimage, value.AllocationSequence)
	writeOptionalText(&preimage, value.EligibilityClass)
	return append([]byte(nil), preimage.Bytes()...)
}
