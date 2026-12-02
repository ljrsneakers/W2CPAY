// Package paidkeyset implements the canonical, domain-separated encoding for
// the immutable allocation set that establishes a Schema56 PAID generation.
// It is a pure candidate component: it does not read a database, grant a
// capability, or authorize a Schema56 runtime.
package paidkeyset

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"sort"
)

const (
	FundingContractVersion int32 = 2

	// MaxAllocationKeys is bounded by the 16 KiB invoice history snapshot,
	// which is stricter than the 64 KiB outbox payload constraint.
	MaxAllocationKeys = 48
	MaxPreimageBytes  = 12_288

	// These are builder budgets, below the database constraints. A persistence
	// adapter must measure the complete database JSON objects, not just this
	// keyset, before it is permitted to establish a PAID fact.
	MaxHistorySnapshotBytes   = 15_360
	MaxPaidOutboxPayloadBytes = 49_152
)

const digestDomainV2 = "W2CPAY_SCHEMA56_PAID_ALLOCATION_SET_V2\x00"

var (
	ErrInvalidGeneration = errors.New("invalid paid allocation generation")
	ErrBudgetExceeded    = errors.New("paid allocation keyset budget exceeded")
)

// Allocation is one immutable confirmed allocation in a PAID generation.
// AmountAtomic is canonical positive base-10 text because the database uses
// numeric(78,0), which cannot be represented by int64.
type Allocation struct {
	AllocationID string
	Network      string
	TxID         string
	EventIndex   int32
	AmountAtomic string
}

type Generation struct {
	InvoiceID             string
	PaidInvoiceVersion    int64
	Allocations           []Allocation
	ConfirmedAmountAtomic string
}

// Encoding contains a defensive copy of the sorted allocation set and the
// exact bytes hashed by both Go and PostgreSQL candidate implementations.
type Encoding struct {
	SortedAllocations []Allocation
	Preimage          []byte
	Digest            [sha256.Size]byte
}

type normalizedAllocation struct {
	public       Allocation
	allocationID [16]byte
	txID         [32]byte
	amount       *big.Int
}

// Encode validates, sorts and encodes a complete PAID allocation set. Every
// field is encoded as u32be(length) || value. JSON is deliberately not an
// input to the digest.
func Encode(generation Generation) (Encoding, error) {
	if generation.PaidInvoiceVersion <= 0 || len(generation.Allocations) == 0 {
		return Encoding{}, ErrInvalidGeneration
	}
	if len(generation.Allocations) > MaxAllocationKeys {
		return Encoding{}, ErrBudgetExceeded
	}
	invoiceID, ok := parseCanonicalUUID(generation.InvoiceID)
	if !ok {
		return Encoding{}, ErrInvalidGeneration
	}
	confirmedAmount, ok := parseAtomicAmount(generation.ConfirmedAmountAtomic)
	if !ok {
		return Encoding{}, ErrInvalidGeneration
	}

	normalized := make([]normalizedAllocation, len(generation.Allocations))
	total := new(big.Int)
	for index, allocation := range generation.Allocations {
		allocationID, valid := parseCanonicalUUID(allocation.AllocationID)
		if !valid || !validNetwork(allocation.Network) ||
			!isLowerHex(allocation.TxID, 64) || allocation.EventIndex < 0 {
			return Encoding{}, ErrInvalidGeneration
		}
		amount, valid := parseAtomicAmount(allocation.AmountAtomic)
		if !valid {
			return Encoding{}, ErrInvalidGeneration
		}
		var txID [32]byte
		if _, err := hex.Decode(txID[:], []byte(allocation.TxID)); err != nil {
			return Encoding{}, ErrInvalidGeneration
		}
		normalized[index] = normalizedAllocation{
			public:       allocation,
			allocationID: allocationID,
			txID:         txID,
			amount:       amount,
		}
		total.Add(total, amount)
	}
	if total.Cmp(confirmedAmount) != 0 {
		return Encoding{}, ErrInvalidGeneration
	}

	sort.Slice(normalized, func(left, right int) bool {
		return less(normalized[left], normalized[right])
	})
	for index := range normalized {
		if index == 0 {
			continue
		}
		previous, current := normalized[index-1], normalized[index]
		if previous.allocationID == current.allocationID ||
			(previous.public.Network == current.public.Network &&
				previous.txID == current.txID &&
				previous.public.EventIndex == current.public.EventIndex) {
			return Encoding{}, ErrInvalidGeneration
		}
	}

	var preimage bytes.Buffer
	writeField(&preimage, []byte(digestDomainV2))
	writeInt32Field(&preimage, FundingContractVersion)
	writeField(&preimage, invoiceID[:])
	writeInt64Field(&preimage, generation.PaidInvoiceVersion)
	writeInt32Field(&preimage, int32(len(normalized)))

	sorted := make([]Allocation, len(normalized))
	for index, allocation := range normalized {
		sorted[index] = allocation.public
		writeField(&preimage, allocation.allocationID[:])
		writeField(&preimage, []byte(allocation.public.Network))
		writeField(&preimage, allocation.txID[:])
		writeInt32Field(&preimage, allocation.public.EventIndex)
		writeField(&preimage, []byte(allocation.public.AmountAtomic))
	}
	writeField(&preimage, []byte(generation.ConfirmedAmountAtomic))
	if preimage.Len() > MaxPreimageBytes {
		return Encoding{}, ErrBudgetExceeded
	}

	encoded := append([]byte(nil), preimage.Bytes()...)
	return Encoding{
		SortedAllocations: sorted,
		Preimage:          encoded,
		Digest:            sha256.Sum256(encoded),
	}, nil
}

func less(left, right normalizedAllocation) bool {
	if left.public.Network != right.public.Network {
		return left.public.Network < right.public.Network
	}
	if comparison := bytes.Compare(left.txID[:], right.txID[:]); comparison != 0 {
		return comparison < 0
	}
	if left.public.EventIndex != right.public.EventIndex {
		return left.public.EventIndex < right.public.EventIndex
	}
	return bytes.Compare(left.allocationID[:], right.allocationID[:]) < 0
}

func parseCanonicalUUID(value string) ([16]byte, bool) {
	var parsed [16]byte
	if len(value) != 36 || value[8] != '-' || value[13] != '-' ||
		value[18] != '-' || value[23] != '-' {
		return parsed, false
	}
	compact := make([]byte, 0, 32)
	for index := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !isLowerHexByte(value[index]) {
			return parsed, false
		}
		compact = append(compact, value[index])
	}
	if _, err := hex.Decode(parsed[:], compact); err != nil {
		return [16]byte{}, false
	}
	return parsed, true
}

func validNetwork(value string) bool {
	if len(value) == 0 || len(value) > 20 || value[0] < 'A' || value[0] > 'Z' {
		return false
	}
	for index := 1; index < len(value); index++ {
		character := value[index]
		if (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') &&
			character != '_' && character != '-' {
			return false
		}
	}
	return true
}

func isLowerHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for index := range value {
		if !isLowerHexByte(value[index]) {
			return false
		}
	}
	return true
}

func isLowerHexByte(value byte) bool {
	return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f')
}

func parseAtomicAmount(value string) (*big.Int, bool) {
	if len(value) == 0 || len(value) > 78 || value[0] < '1' || value[0] > '9' {
		return nil, false
	}
	for index := 1; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return nil, false
		}
	}
	parsed, ok := new(big.Int).SetString(value, 10)
	return parsed, ok && parsed.Sign() > 0
}

func writeField(destination *bytes.Buffer, value []byte) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	destination.Write(length[:])
	destination.Write(value)
}

func writeInt32Field(destination *bytes.Buffer, value int32) {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], uint32(value))
	writeField(destination, encoded[:])
}

func writeInt64Field(destination *bytes.Buffer, value int64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], uint64(value))
	writeField(destination, encoded[:])
}
