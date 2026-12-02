// Package cumulativefundingv2 freezes the transport-neutral result and proof
// ABI for the dark Schema56 cumulative funding candidate. It deliberately has
// no database adapter or runtime scheduler.
package cumulativefundingv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"time"
)

const (
	MinBatchSize            int32 = 1
	MaxBatchSize            int32 = 100
	ExpectedABIVersion      int32 = 2
	ExpectedEvidenceVersion int32 = 1
)

const proofDomainV2 = "W2CPAY_SCHEMA56_CUMULATIVE_FUNDING_V2_PROOF\x00"

var ErrInvalidContract = errors.New("invalid cumulative funding V2 contract")

type RequestID [16]byte

func (id RequestID) Valid() bool {
	nonzero := false
	for _, value := range id {
		nonzero = nonzero || value != 0
	}
	version := id[6] >> 4
	return nonzero && id[8]&0xc0 == 0x80 && version >= 1 && version <= 8
}

// Result counters are disjoint, exhaustive Invoice outcomes. They never count
// transfers or allocations. Every examined Invoice contributes to exactly one
// of Partial, Paid, Overpaid, ManualReviewed or Skipped.
type Result struct {
	Examined       int64
	Partial        int64
	Paid           int64
	Overpaid       int64
	ManualReviewed int64
	Skipped        int64
}

func (result Result) Valid(limit int32) bool {
	if limit < MinBatchSize || limit > MaxBatchSize ||
		result.Examined < 0 || result.Examined > int64(limit) {
		return false
	}
	// Subtraction validates the partition without a potentially overflowing
	// sum, even if this function is called on hostile decoded values.
	remaining := result.Examined
	for _, count := range []int64{
		result.Partial,
		result.Paid,
		result.Overpaid,
		result.ManualReviewed,
		result.Skipped,
	} {
		if count < 0 || count > remaining {
			return false
		}
		remaining -= count
	}
	return remaining == 0
}

type Proof struct {
	RequestID       RequestID
	Limit           int32
	Result          Result
	ABIVersion      int32
	EvidenceVersion int32
	EffectsDigest   [sha256.Size]byte
	ProofDigest     [sha256.Size]byte
	CommittedAt     time.Time
}

// ComputeProofDigest uses the same u32be(length) || value framing as the
// frozen M29 V2 proof. CommittedAt is evidence metadata and is not hashed.
func ComputeProofDigest(proof Proof) ([sha256.Size]byte, error) {
	if !validProofFields(proof) {
		return [sha256.Size]byte{}, ErrInvalidContract
	}
	var preimage bytes.Buffer
	writeField(&preimage, []byte(proofDomainV2))
	writeField(&preimage, proof.RequestID[:])
	writeInt32Field(&preimage, proof.Limit)
	for _, count := range []int64{
		proof.Result.Examined,
		proof.Result.Partial,
		proof.Result.Paid,
		proof.Result.Overpaid,
		proof.Result.ManualReviewed,
		proof.Result.Skipped,
	} {
		writeInt64Field(&preimage, count)
	}
	writeInt32Field(&preimage, proof.ABIVersion)
	writeInt32Field(&preimage, proof.EvidenceVersion)
	writeField(&preimage, proof.EffectsDigest[:])
	return sha256.Sum256(preimage.Bytes()), nil
}

func (proof Proof) ValidFor(requestID RequestID, limit int32, result Result) bool {
	if proof.RequestID != requestID || proof.Limit != limit ||
		proof.Result != result || proof.CommittedAt.IsZero() ||
		!validProofFields(proof) {
		return false
	}
	expected, err := ComputeProofDigest(proof)
	return err == nil &&
		subtle.ConstantTimeCompare(expected[:], proof.ProofDigest[:]) == 1
}

func validProofFields(proof Proof) bool {
	return proof.RequestID.Valid() && proof.Result.Valid(proof.Limit) &&
		proof.ABIVersion == ExpectedABIVersion &&
		proof.EvidenceVersion == ExpectedEvidenceVersion &&
		proof.EffectsDigest != [sha256.Size]byte{}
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
