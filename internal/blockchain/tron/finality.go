package tron

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math"
	"strings"
	"time"
)

const (
	ReceiptExecutionSuccess ReceiptExecution = "SUCCESS"
	ReceiptExecutionFailed  ReceiptExecution = "FAILED"

	FinalityObservationSolidified FinalityObservationResult = "SOLIDIFIED"

	maxTrustDomainLength = 253
)

var (
	ErrInvalidReceipt             = errors.New("invalid TRON receipt")
	ErrReceiptNotSuccessful       = errors.New("TRON receipt is not successful")
	ErrInvalidFinalityObservation = errors.New(
		"invalid TRON finality observation",
	)
	ErrNonIndependentTrustDomain = errors.New(
		"TRON finality observations are not independently operated",
	)
	ErrFinalityObservationConflict = errors.New(
		"conflicting TRON finality observations",
	)
)

type ReceiptExecution string

func (execution ReceiptExecution) Valid() bool {
	return execution == ReceiptExecutionSuccess ||
		execution == ReceiptExecutionFailed
}

func (execution ReceiptExecution) Successful() bool {
	return execution == ReceiptExecutionSuccess
}

type BlockReference struct {
	number uint64
	hash   BlockHash
}

func NewBlockReference(number uint64, hash BlockHash) (BlockReference, error) {
	result := BlockReference{number: number, hash: hash}
	if !result.Valid() {
		return BlockReference{}, ErrInvalidFinalityObservation
	}
	return result, nil
}

func (block BlockReference) Valid() bool {
	return block.number > 0 &&
		block.number <= math.MaxInt64 &&
		block.hash.Valid() &&
		binary.BigEndian.Uint64(block.hash[:8]) == block.number
}

func (block BlockReference) Number() uint64 {
	return block.number
}

func (block BlockReference) Hash() BlockHash {
	return block.hash
}

type EventFingerprint [sha256.Size]byte

func (fingerprint EventFingerprint) Valid() bool {
	var combined byte
	for _, value := range fingerprint {
		combined |= value
	}
	return combined != 0
}

func (fingerprint EventFingerprint) Hex() string {
	if !fingerprint.Valid() {
		return ""
	}
	return hex.EncodeToString(fingerprint[:])
}

type TransferReceipt struct {
	transactionID  TransactionID
	eventIndex     uint32
	block          BlockReference
	blockTimestamp time.Time
	execution      ReceiptExecution
	transfer       TransferEvent
	fingerprint    EventFingerprint
}

func NewSuccessfulTransferReceipt(
	transactionID TransactionID,
	eventIndex uint32,
	block BlockReference,
	blockTimestamp time.Time,
	execution ReceiptExecution,
	transfer TransferEvent,
) (TransferReceipt, error) {
	if !transactionID.Valid() ||
		eventIndex > math.MaxInt32 ||
		!block.Valid() ||
		!validTRONBlockTimestamp(blockTimestamp) ||
		!execution.Valid() ||
		!transfer.Valid() {
		return TransferReceipt{}, ErrInvalidReceipt
	}
	if !execution.Successful() {
		return TransferReceipt{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidReceipt,
			ErrReceiptNotSuccessful,
		)
	}

	blockTimestamp = time.UnixMilli(blockTimestamp.UnixMilli()).UTC()
	receipt := TransferReceipt{
		transactionID:  transactionID,
		eventIndex:     eventIndex,
		block:          block,
		blockTimestamp: blockTimestamp,
		execution:      execution,
		transfer:       transfer,
	}
	receipt.fingerprint = transferEventFingerprint(receipt)
	if !receipt.Valid() {
		return TransferReceipt{}, ErrInvalidReceipt
	}
	return receipt, nil
}

func (receipt TransferReceipt) Valid() bool {
	return receipt.transactionID.Valid() &&
		receipt.eventIndex <= math.MaxInt32 &&
		receipt.block.Valid() &&
		validTRONBlockTimestamp(receipt.blockTimestamp) &&
		receipt.execution.Successful() &&
		receipt.transfer.Valid() &&
		receipt.fingerprint.Valid() &&
		receipt.fingerprint == transferEventFingerprint(receipt)
}

func (receipt TransferReceipt) TransactionID() TransactionID {
	return receipt.transactionID
}

func (receipt TransferReceipt) EventIndex() uint32 {
	return receipt.eventIndex
}

func (receipt TransferReceipt) Block() BlockReference {
	return receipt.block
}

func (receipt TransferReceipt) BlockTimestamp() time.Time {
	return receipt.blockTimestamp
}

func (receipt TransferReceipt) Execution() ReceiptExecution {
	return receipt.execution
}

func (receipt TransferReceipt) Transfer() TransferEvent {
	return receipt.transfer
}

func (receipt TransferReceipt) Fingerprint() EventFingerprint {
	return receipt.fingerprint
}

type FinalityObservationResult string

func (result FinalityObservationResult) Valid() bool {
	return result == FinalityObservationSolidified
}

type FinalityObservation struct {
	trustDomain    string
	observedAt     time.Time
	solidifiedHead BlockReference
	result         FinalityObservationResult
	receipt        TransferReceipt
}

func NewSolidifiedFinalityObservation(
	trustDomain string,
	observedAt time.Time,
	solidifiedHead BlockReference,
	receipt TransferReceipt,
) (FinalityObservation, error) {
	if !validFinalityTrustDomain(trustDomain) ||
		observedAt.IsZero() ||
		!solidifiedHead.Valid() ||
		!receipt.Valid() ||
		solidifiedHead.number < receipt.block.number ||
		(solidifiedHead.number == receipt.block.number &&
			solidifiedHead.hash != receipt.block.hash) {
		return FinalityObservation{}, ErrInvalidFinalityObservation
	}
	observedAt = observedAt.UTC().Round(time.Microsecond)
	if observedAt.Before(receipt.blockTimestamp) {
		return FinalityObservation{}, ErrInvalidFinalityObservation
	}
	observation := FinalityObservation{
		trustDomain:    trustDomain,
		observedAt:     observedAt,
		solidifiedHead: solidifiedHead,
		result:         FinalityObservationSolidified,
		receipt:        receipt,
	}
	if !observation.Valid() {
		return FinalityObservation{}, ErrInvalidFinalityObservation
	}
	return observation, nil
}

func (observation FinalityObservation) Valid() bool {
	return validFinalityTrustDomain(observation.trustDomain) &&
		!observation.observedAt.IsZero() &&
		observation.solidifiedHead.Valid() &&
		observation.result.Valid() &&
		observation.receipt.Valid() &&
		observation.solidifiedHead.number >=
			observation.receipt.block.number &&
		(observation.solidifiedHead.number >
			observation.receipt.block.number ||
			observation.solidifiedHead.hash ==
				observation.receipt.block.hash) &&
		!observation.observedAt.Before(
			observation.receipt.blockTimestamp,
		)
}

func (observation FinalityObservation) TrustDomain() string {
	return observation.trustDomain
}

func (observation FinalityObservation) ObservedAt() time.Time {
	return observation.observedAt
}

func (observation FinalityObservation) SolidifiedHead() BlockReference {
	return observation.solidifiedHead
}

func (observation FinalityObservation) Result() FinalityObservationResult {
	return observation.result
}

func (observation FinalityObservation) Receipt() TransferReceipt {
	return observation.receipt
}

func (observation FinalityObservation) EventFingerprint() EventFingerprint {
	return observation.receipt.fingerprint
}

type FinalityObservationRelation string

const (
	FinalityObservationsConsistent FinalityObservationRelation = "CONSISTENT"
	FinalityObservationsConflict   FinalityObservationRelation = "CONFLICT"
)

// CompareIndependentFinalityObservations is a diagnostic consistency check.
// Different trustDomain strings do not prove operational independence. The
// authoritative quorum boundary must derive provider-group identity from the
// PostgreSQL session_user and count at most one vote per group. Provider head
// and local observation time are intentionally excluded from the event
// fingerprint because authorized independent providers may observe at
// different valid solidified heights and times.
func CompareIndependentFinalityObservations(
	left FinalityObservation,
	right FinalityObservation,
) (FinalityObservationRelation, error) {
	if !left.Valid() || !right.Valid() {
		return "", ErrInvalidFinalityObservation
	}
	if left.trustDomain == right.trustDomain {
		return "", ErrNonIndependentTrustDomain
	}
	if left.EventFingerprint() != right.EventFingerprint() {
		return FinalityObservationsConflict, ErrFinalityObservationConflict
	}
	return FinalityObservationsConsistent, nil
}

func transferEventFingerprint(
	receipt TransferReceipt,
) EventFingerprint {
	hasher := sha256.New()
	writeFinalityFingerprintField(
		hasher,
		[]byte("w2cpay-tron-usdt-transfer-event-v1"),
	)
	writeFinalityFingerprintField(hasher, []byte(MainnetNetwork))
	writeFinalityFingerprintField(hasher, []byte(MainnetChainID))
	writeFinalityFingerprintField(
		hasher,
		[]byte(MainnetCheckpointBlockID),
	)
	writeFinalityFingerprintField(hasher, receipt.transactionID[:])

	var eventIndex [4]byte
	binary.BigEndian.PutUint32(eventIndex[:], receipt.eventIndex)
	writeFinalityFingerprintField(hasher, eventIndex[:])

	var blockNumber [8]byte
	binary.BigEndian.PutUint64(blockNumber[:], receipt.block.number)
	writeFinalityFingerprintField(hasher, blockNumber[:])
	writeFinalityFingerprintField(hasher, receipt.block.hash[:])

	var timestamp [8]byte
	binary.BigEndian.PutUint64(
		timestamp[:],
		uint64(receipt.blockTimestamp.UnixMilli()),
	)
	writeFinalityFingerprintField(hasher, timestamp[:])
	writeFinalityFingerprintField(hasher, []byte(receipt.execution))
	transferTopic := TRC20TransferTopic()
	writeFinalityFingerprintField(hasher, transferTopic[:])
	writeFinalityFingerprintField(
		hasher,
		receipt.transfer.contract[:],
	)
	writeFinalityFingerprintField(hasher, receipt.transfer.from[:])
	writeFinalityFingerprintField(hasher, receipt.transfer.to[:])
	writeFinalityFingerprintField(
		hasher,
		receipt.transfer.amount.value[:],
	)

	var result EventFingerprint
	copy(result[:], hasher.Sum(nil))
	return result
}

func writeFinalityFingerprintField(destination hash.Hash, value []byte) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(value)))
	_, _ = destination.Write(length[:])
	_, _ = destination.Write(value)
}

func validTRONBlockTimestamp(value time.Time) bool {
	return !value.IsZero() &&
		value.After(time.Unix(0, 0)) &&
		value.Nanosecond()%int(time.Millisecond) == 0
}

func validFinalityTrustDomain(value string) bool {
	if len(value) < 1 ||
		len(value) > maxTrustDomainLength ||
		value != strings.ToLower(value) ||
		strings.HasPrefix(value, ".") ||
		strings.HasSuffix(value, ".") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 ||
			label[0] == '-' ||
			label[len(label)-1] == '-' {
			return false
		}
		for _, character := range []byte(label) {
			if (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') ||
				character == '-' {
				continue
			}
			return false
		}
	}
	return true
}
