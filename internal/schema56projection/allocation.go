// Package schema56projection contains pure, transport-neutral canonical
// projections for the dark Schema56 cumulative-funding candidate. It owns no
// database capability and does not authorize a migration or runtime writer.
package schema56projection

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"sort"
	"time"
)

const (
	allocationRowDomainV1 = "W2CPAY_SCHEMA56_ALLOCATION_PROJECTION_V1\x00"
	allocationSetDomainV1 = "W2CPAY_SCHEMA56_ALLOCATION_SET_PROJECTION_V1\x00"
)

var ErrInvalidProjection = errors.New("invalid Schema56 canonical projection")

type UUID [16]byte
type Digest [sha256.Size]byte

func (id UUID) Valid() bool {
	nonzero := false
	for _, value := range id {
		nonzero = nonzero || value != 0
	}
	version := id[6] >> 4
	return nonzero && id[8]&0xc0 == 0x80 && version >= 1 && version <= 8
}

func (digest Digest) Valid() bool { return digest != Digest{} }

type OptionalUUID struct {
	Value UUID
	Valid bool
}

type OptionalDigest struct {
	Value Digest
	Valid bool
}

type OptionalInt64 struct {
	Value int64
	Valid bool
}

type OptionalInt16 struct {
	Value int16
	Valid bool
}

type OptionalText struct {
	Value string
	Valid bool
}

// Allocation is the complete immutable money/evidence projection used by the
// cumulative effect bundle. TransactionAmountAtomic is a validation input and
// is intentionally encoded only once through AllocatedAmountAtomic.
type Allocation struct {
	ID                               UUID
	InvoiceID                        UUID
	BlockchainTransactionID          UUID
	Network                          string
	TxID                             string
	EventIndex                       int32
	AllocatedAmountAtomic            string
	TransactionAmountAtomic          string
	MatchMethod                      string
	Status                           string
	MatchContractVersion             int16
	ReservationID                    UUID
	DiscoveryBatchID                 OptionalUUID
	FinalityDecisionID               UUID
	WalletComplianceCheckID          UUID
	MatchEvidenceSHA256              OptionalDigest
	ConfirmedAt                      time.Time
	AllocationSequence               OptionalInt64
	EligibilityClass                 OptionalText
	IdempotencyKeySHA256             OptionalDigest
	CumulativeEvidenceSHA256         OptionalDigest
	DiscoveryEvidenceVersion         OptionalInt16
	DiscoveryProvenanceTransactionID OptionalUUID
	DiscoveryAggregationID           OptionalUUID
	DiscoveryPromotionID             OptionalUUID
	ActivationAttestationID          OptionalUUID
	CreatedAt                        time.Time
}

type AllocationSet struct {
	InvoiceID   UUID
	Allocations []Allocation
}

type AllocationSetEncoding struct {
	SortedAllocations []Allocation
	RowDigests        []Digest
	Preimage          []byte
	Digest            Digest
}

type normalizedAllocation struct {
	allocation Allocation
	txID       [32]byte
	amount     *big.Int
}

// EncodeAllocationSet validates every branch, hashes each exact row projection
// and then hashes the complete sorted set. Empty complete-before sets have a
// deterministic digest. Callers must represent an empty inserted set as NULL
// in the outer effect row rather than substituting that digest.
func EncodeAllocationSet(set AllocationSet) (AllocationSetEncoding, error) {
	if !set.InvoiceID.Valid() || len(set.Allocations) > math.MaxInt32 {
		return AllocationSetEncoding{}, ErrInvalidProjection
	}
	normalized := make([]normalizedAllocation, len(set.Allocations))
	allocationIDs := make(map[UUID]struct{}, len(set.Allocations))
	transactionIDs := make(map[UUID]struct{}, len(set.Allocations))
	type eventIdentity struct {
		network    string
		txID       [32]byte
		eventIndex int32
	}
	events := make(map[eventIdentity]struct{}, len(set.Allocations))
	for index, allocation := range set.Allocations {
		value, err := normalizeAllocation(set.InvoiceID, allocation)
		if err != nil {
			return AllocationSetEncoding{}, err
		}
		event := eventIdentity{
			network:    value.allocation.Network,
			txID:       value.txID,
			eventIndex: value.allocation.EventIndex,
		}
		if _, duplicate := allocationIDs[value.allocation.ID]; duplicate {
			return AllocationSetEncoding{}, ErrInvalidProjection
		}
		if _, duplicate := transactionIDs[value.allocation.BlockchainTransactionID]; duplicate {
			return AllocationSetEncoding{}, ErrInvalidProjection
		}
		if _, duplicate := events[event]; duplicate {
			return AllocationSetEncoding{}, ErrInvalidProjection
		}
		allocationIDs[value.allocation.ID] = struct{}{}
		transactionIDs[value.allocation.BlockchainTransactionID] = struct{}{}
		events[event] = struct{}{}
		normalized[index] = value
	}
	sort.Slice(normalized, func(left, right int) bool {
		return lessAllocation(normalized[left], normalized[right])
	})

	rowDigests := make([]Digest, len(normalized))
	sorted := make([]Allocation, len(normalized))
	for index, value := range normalized {
		rowPreimage := encodeAllocationRow(value)
		rowDigests[index] = Digest(sha256.Sum256(rowPreimage))
		sorted[index] = value.allocation
	}

	var preimage bytes.Buffer
	writeField(&preimage, []byte(allocationSetDomainV1))
	writeField(&preimage, set.InvoiceID[:])
	writeInt32Field(&preimage, int32(len(rowDigests)))
	for _, digest := range rowDigests {
		writeField(&preimage, digest[:])
	}
	encoded := append([]byte(nil), preimage.Bytes()...)
	return AllocationSetEncoding{
		SortedAllocations: sorted,
		RowDigests:        rowDigests,
		Preimage:          encoded,
		Digest:            Digest(sha256.Sum256(encoded)),
	}, nil
}

func normalizeAllocation(invoiceID UUID, allocation Allocation) (normalizedAllocation, error) {
	if !allocation.ID.Valid() || allocation.InvoiceID != invoiceID ||
		!allocation.BlockchainTransactionID.Valid() ||
		!validNetwork(allocation.Network) ||
		!isLowerHex(allocation.TxID, 64) || allocation.EventIndex < 0 ||
		!allocation.ReservationID.Valid() ||
		!allocation.FinalityDecisionID.Valid() ||
		!allocation.WalletComplianceCheckID.Valid() ||
		allocation.Status != "CONFIRMED" ||
		!validTimestamp(allocation.CreatedAt) ||
		!validTimestamp(allocation.ConfirmedAt) ||
		allocation.ConfirmedAt.Before(allocation.CreatedAt) ||
		!canonicalOptionalUUID(allocation.DiscoveryBatchID) ||
		!canonicalOptionalUUID(allocation.DiscoveryProvenanceTransactionID) ||
		!canonicalOptionalUUID(allocation.DiscoveryAggregationID) ||
		!canonicalOptionalUUID(allocation.DiscoveryPromotionID) ||
		!canonicalOptionalUUID(allocation.ActivationAttestationID) ||
		!canonicalOptionalDigest(allocation.MatchEvidenceSHA256) ||
		!canonicalOptionalDigest(allocation.IdempotencyKeySHA256) ||
		!canonicalOptionalDigest(allocation.CumulativeEvidenceSHA256) ||
		!canonicalOptionalInt64(allocation.AllocationSequence) ||
		!canonicalOptionalInt16(allocation.DiscoveryEvidenceVersion) ||
		!canonicalOptionalText(allocation.EligibilityClass) {
		return normalizedAllocation{}, ErrInvalidProjection
	}
	amount, valid := parseAtomicAmount(allocation.AllocatedAmountAtomic)
	transactionAmount, transactionValid := parseAtomicAmount(allocation.TransactionAmountAtomic)
	if !valid || !transactionValid || amount.Cmp(transactionAmount) != 0 {
		return normalizedAllocation{}, ErrInvalidProjection
	}

	switch allocation.MatchContractVersion {
	case 1:
		if allocation.MatchMethod != "EXACT_AMOUNT" ||
			!allocation.DiscoveryBatchID.Valid ||
			!allocation.MatchEvidenceSHA256.Valid ||
			allocation.AllocationSequence.Valid ||
			allocation.EligibilityClass.Valid ||
			allocation.IdempotencyKeySHA256.Valid ||
			allocation.CumulativeEvidenceSHA256.Valid ||
			allocation.DiscoveryEvidenceVersion.Valid ||
			allocation.DiscoveryProvenanceTransactionID.Valid ||
			allocation.DiscoveryAggregationID.Valid ||
			allocation.DiscoveryPromotionID.Valid ||
			allocation.ActivationAttestationID.Valid {
			return normalizedAllocation{}, ErrInvalidProjection
		}
	case 2:
		if allocation.MatchMethod != "CUMULATIVE_ATOMIC" ||
			allocation.MatchEvidenceSHA256.Valid ||
			!allocation.AllocationSequence.Valid || allocation.AllocationSequence.Value < 1 ||
			!validEligibility(allocation.EligibilityClass) ||
			!allocation.IdempotencyKeySHA256.Valid ||
			!allocation.CumulativeEvidenceSHA256.Valid ||
			!allocation.DiscoveryEvidenceVersion.Valid {
			return normalizedAllocation{}, ErrInvalidProjection
		}
		switch allocation.DiscoveryEvidenceVersion.Value {
		case 2:
			if !allocation.DiscoveryBatchID.Valid ||
				allocation.DiscoveryProvenanceTransactionID.Valid ||
				allocation.DiscoveryAggregationID.Valid ||
				allocation.DiscoveryPromotionID.Valid ||
				allocation.ActivationAttestationID.Valid {
				return normalizedAllocation{}, ErrInvalidProjection
			}
		case 3:
			if allocation.DiscoveryBatchID.Valid ||
				!allocation.DiscoveryProvenanceTransactionID.Valid ||
				allocation.DiscoveryProvenanceTransactionID.Value != allocation.BlockchainTransactionID ||
				!allocation.DiscoveryAggregationID.Valid ||
				!allocation.DiscoveryPromotionID.Valid ||
				!allocation.ActivationAttestationID.Valid {
				return normalizedAllocation{}, ErrInvalidProjection
			}
		default:
			return normalizedAllocation{}, ErrInvalidProjection
		}
	default:
		return normalizedAllocation{}, ErrInvalidProjection
	}

	var txID [32]byte
	if _, err := hex.Decode(txID[:], []byte(allocation.TxID)); err != nil {
		return normalizedAllocation{}, ErrInvalidProjection
	}
	allocation.ConfirmedAt = allocation.ConfirmedAt.UTC()
	allocation.CreatedAt = allocation.CreatedAt.UTC()
	return normalizedAllocation{allocation: allocation, txID: txID, amount: amount}, nil
}

func encodeAllocationRow(value normalizedAllocation) []byte {
	allocation := value.allocation
	var preimage bytes.Buffer
	writeField(&preimage, []byte(allocationRowDomainV1))
	writeField(&preimage, allocation.ID[:])
	writeField(&preimage, allocation.InvoiceID[:])
	writeField(&preimage, allocation.BlockchainTransactionID[:])
	writeField(&preimage, []byte(allocation.Network))
	writeField(&preimage, value.txID[:])
	writeInt32Field(&preimage, allocation.EventIndex)
	writeField(&preimage, []byte(allocation.AllocatedAmountAtomic))
	writeField(&preimage, []byte(allocation.MatchMethod))
	writeField(&preimage, []byte(allocation.Status))
	writeInt16Field(&preimage, allocation.MatchContractVersion)
	writeField(&preimage, allocation.ReservationID[:])
	writeOptionalUUID(&preimage, allocation.DiscoveryBatchID)
	writeField(&preimage, allocation.FinalityDecisionID[:])
	writeField(&preimage, allocation.WalletComplianceCheckID[:])
	writeOptionalDigest(&preimage, allocation.MatchEvidenceSHA256)
	writeInt64Field(&preimage, allocation.ConfirmedAt.UnixMicro())
	writeOptionalInt64(&preimage, allocation.AllocationSequence)
	writeOptionalText(&preimage, allocation.EligibilityClass)
	writeOptionalDigest(&preimage, allocation.IdempotencyKeySHA256)
	writeOptionalDigest(&preimage, allocation.CumulativeEvidenceSHA256)
	writeOptionalInt16(&preimage, allocation.DiscoveryEvidenceVersion)
	writeOptionalUUID(&preimage, allocation.DiscoveryProvenanceTransactionID)
	writeOptionalUUID(&preimage, allocation.DiscoveryAggregationID)
	writeOptionalUUID(&preimage, allocation.DiscoveryPromotionID)
	writeOptionalUUID(&preimage, allocation.ActivationAttestationID)
	writeInt64Field(&preimage, allocation.CreatedAt.UnixMicro())
	return append([]byte(nil), preimage.Bytes()...)
}

func lessAllocation(left, right normalizedAllocation) bool {
	if left.allocation.Network != right.allocation.Network {
		return left.allocation.Network < right.allocation.Network
	}
	if comparison := bytes.Compare(left.txID[:], right.txID[:]); comparison != 0 {
		return comparison < 0
	}
	if left.allocation.EventIndex != right.allocation.EventIndex {
		return left.allocation.EventIndex < right.allocation.EventIndex
	}
	return bytes.Compare(left.allocation.ID[:], right.allocation.ID[:]) < 0
}

func validNetwork(value string) bool {
	if len(value) == 0 || len(value) > 20 || value[0] < 'A' || value[0] > 'Z' {
		return false
	}
	for index := 1; index < len(value); index++ {
		character := value[index]
		if (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') && character != '_' && character != '-' {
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
		character := value[index]
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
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

func validTimestamp(value time.Time) bool {
	return !value.IsZero() && value.Nanosecond()%1_000 == 0 &&
		value.Year() >= 1 && value.Year() <= 9999
}

func validEligibility(value OptionalText) bool {
	if !value.Valid {
		return false
	}
	switch value.Value {
	case "IN_WINDOW", "LATE", "POST_PAID", "POST_CANCELLED":
		return true
	default:
		return false
	}
}

func canonicalOptionalUUID(value OptionalUUID) bool {
	return value.Valid && value.Value.Valid() || !value.Valid && value.Value == (UUID{})
}

func canonicalOptionalDigest(value OptionalDigest) bool {
	return value.Valid && value.Value.Valid() || !value.Valid && value.Value == (Digest{})
}

func canonicalOptionalInt64(value OptionalInt64) bool {
	return value.Valid || value.Value == 0
}

func canonicalOptionalInt16(value OptionalInt16) bool {
	return value.Valid || value.Value == 0
}

func canonicalOptionalText(value OptionalText) bool {
	return value.Valid && value.Value != "" || !value.Valid && value.Value == ""
}

func writeField(destination *bytes.Buffer, value []byte) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	destination.Write(length[:])
	destination.Write(value)
}

func writeNull(destination *bytes.Buffer) {
	destination.Write([]byte{0xff, 0xff, 0xff, 0xff})
}

func writeInt16Field(destination *bytes.Buffer, value int16) {
	var encoded [2]byte
	binary.BigEndian.PutUint16(encoded[:], uint16(value))
	writeField(destination, encoded[:])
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

func writeOptionalUUID(destination *bytes.Buffer, value OptionalUUID) {
	if !value.Valid {
		writeNull(destination)
		return
	}
	writeField(destination, value.Value[:])
}

func writeOptionalDigest(destination *bytes.Buffer, value OptionalDigest) {
	if !value.Valid {
		writeNull(destination)
		return
	}
	writeField(destination, value.Value[:])
}

func writeOptionalInt64(destination *bytes.Buffer, value OptionalInt64) {
	if !value.Valid {
		writeNull(destination)
		return
	}
	writeInt64Field(destination, value.Value)
}

func writeOptionalInt16(destination *bytes.Buffer, value OptionalInt16) {
	if !value.Valid {
		writeNull(destination)
		return
	}
	writeInt16Field(destination, value.Value)
}

func writeOptionalText(destination *bytes.Buffer, value OptionalText) {
	if !value.Valid {
		writeNull(destination)
		return
	}
	writeField(destination, []byte(value.Value))
}
