package schema56projection

import (
	"bytes"
	"encoding/hex"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	legacyV28PaidOriginalDomainV1 = "W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_ORIGINAL_V1\x00"
	legacyV28PaidFundingDomainV1  = "W2CPAY_LEGACY_V28_PAYMENT_PAID_PAYLOAD_FUNDING_FACT_V1\x00"
	legacyV29ManualReviewDomainV1 = "W2CPAY_SCHEMA56_LEGACY_V29_MANUAL_REVIEW_PAYLOAD_V1\x00"
)

// LegacyV28PaidCommon is the typed semantic content shared by the two exact
// immutable V28 payment.paid shapes. Constants such as status, contract
// version and funding outcome are owned by the branch encoder, not callers.
type LegacyV28PaidCommon struct {
	PaymentID            string
	InvoiceNo            string
	OrderID              string
	InvoiceVersion       int64
	Network              string
	Asset                string
	TokenContract        string
	Address              string
	ExpectedAmountAtomic string
	ReceivedAmountAtomic string
	TxID                 string
	EventIndex           int32
	BlockNumber          int64
	BlockTimestamp       time.Time
	PaidAt               time.Time
}

// LegacyV28PaidOriginalV1 represents an immutable pre-M35 payload. It must not
// be normalized into the later funding-fact shape.
type LegacyV28PaidOriginalV1 struct {
	Common LegacyV28PaidCommon
}

// LegacyV28PaidFundingFactV1 represents the M35/M55 payload that includes the
// immutable funding_outcome=EXACT fact immediately after status.
type LegacyV28PaidFundingFactV1 struct {
	Common LegacyV28PaidCommon
}

func EncodeLegacyV28PaidOriginalV1(value LegacyV28PaidOriginalV1) (RowEncoding, error) {
	return encodeLegacyV28Paid(value.Common, legacyV28PaidOriginalDomainV1, false)
}

func EncodeLegacyV28PaidFundingFactV1(value LegacyV28PaidFundingFactV1) (RowEncoding, error) {
	return encodeLegacyV28Paid(value.Common, legacyV28PaidFundingDomainV1, true)
}

func (value LegacyV28PaidOriginalV1) schema56SemanticPayload() (SemanticPayloadBinding, error) {
	encoded, err := EncodeLegacyV28PaidOriginalV1(value)
	return SemanticPayloadBinding{
		EventType:        "payment.paid",
		ContractVersion:  1,
		AggregateVersion: value.Common.InvoiceVersion,
		Digest:           encoded.Digest,
	}, err
}

func (value LegacyV28PaidFundingFactV1) schema56SemanticPayload() (SemanticPayloadBinding, error) {
	encoded, err := EncodeLegacyV28PaidFundingFactV1(value)
	return SemanticPayloadBinding{
		EventType:        "payment.paid",
		ContractVersion:  1,
		AggregateVersion: value.Common.InvoiceVersion,
		Digest:           encoded.Digest,
	}, err
}

func encodeLegacyV28Paid(value LegacyV28PaidCommon, domain string, fundingFact bool) (RowEncoding, error) {
	txID, err := validateLegacyV28Paid(value)
	if err != nil {
		return RowEncoding{}, err
	}
	var preimage bytes.Buffer
	writeField(&preimage, []byte(domain))
	writeInt16Field(&preimage, 1)
	writeField(&preimage, []byte(value.PaymentID))
	writeField(&preimage, []byte(value.InvoiceNo))
	writeField(&preimage, []byte(value.OrderID))
	writeField(&preimage, []byte("PAID"))
	if fundingFact {
		writeField(&preimage, []byte("EXACT"))
	}
	writeInt64Field(&preimage, value.InvoiceVersion)
	writeField(&preimage, []byte(value.Network))
	writeField(&preimage, []byte(value.Asset))
	writeField(&preimage, []byte(value.TokenContract))
	writeField(&preimage, []byte(value.Address))
	writeField(&preimage, []byte(value.ExpectedAmountAtomic))
	writeField(&preimage, []byte(value.ReceivedAmountAtomic))
	writeField(&preimage, txID[:])
	writeInt32Field(&preimage, value.EventIndex)
	writeInt64Field(&preimage, value.BlockNumber)
	writeInt64Field(&preimage, value.BlockTimestamp.UnixMicro())
	writeInt64Field(&preimage, value.PaidAt.UnixMicro())
	return finishRow(&preimage), nil
}

func validateLegacyV28Paid(value LegacyV28PaidCommon) ([32]byte, error) {
	var txID [32]byte
	expected, expectedValid := parseAtomicAmount(value.ExpectedAmountAtomic)
	received, receivedValid := parseAtomicAmount(value.ReceivedAmountAtomic)
	if !validPrefixedULID(value.PaymentID, "pi_") ||
		!validPrefixedULID(value.InvoiceNo, "inv_") ||
		!validUTF8Characters(value.OrderID, 1, 128) ||
		value.InvoiceVersion < 1 || !validNetwork(value.Network) ||
		!validNetwork(value.Asset) ||
		!validUTF8Characters(value.TokenContract, 1, 96) ||
		!validUTF8Characters(value.Address, 1, 96) ||
		!expectedValid || !receivedValid || expected.Cmp(received) != 0 ||
		!isLowerHex(value.TxID, 64) || value.EventIndex < 0 || value.BlockNumber < 0 ||
		!validTimestamp(value.BlockTimestamp) || !validTimestamp(value.PaidAt) {
		return txID, ErrInvalidProjection
	}
	if _, err := hex.Decode(txID[:], []byte(value.TxID)); err != nil {
		return txID, ErrInvalidProjection
	}
	return txID, nil
}

// LegacyV29ManualReviewV1 is the exact legacy M29 reconciliation payload. It
// deliberately excludes cumulative-V2, allocation and arbitrary evidence JSON
// fields that are absent from build_paid_reconciliation_outbox_v1.
type LegacyV29ManualReviewV1 struct {
	PaymentID                       string
	InvoiceNo                       string
	OrderID                         string
	InvoiceVersion                  int64
	Network                         string
	Asset                           string
	TokenContract                   string
	Address                         string
	ExpectedAmountAtomic            string
	ReceivedAmountAtomic            string
	ConfirmedAmountAtomic           string
	PaidAt                          time.Time
	FindingNo                       string
	FindingType                     string
	ReasonCode                      string
	PriorPaidOutboxID               UUID
	PriorPaidOutboxAggregateVersion int64
	PriorPaidOutboxState            string
	PaidOutboxSupersededAt          OptionalTimestamp
	PaidOutboxMayHaveEscaped        bool
	EvidenceSHA256                  Digest
	ManualReviewCaseNo              string
}

func EncodeLegacyV29ManualReviewV1(value LegacyV29ManualReviewV1) (RowEncoding, error) {
	if err := validateLegacyV29ManualReview(value); err != nil {
		return RowEncoding{}, err
	}
	uncertainty := "NO_DELIVERY_ATTEMPT_OBSERVED"
	if value.PaidOutboxMayHaveEscaped {
		uncertainty = "REMOTE_DELIVERY_CANNOT_BE_EXCLUDED"
	}

	var preimage bytes.Buffer
	writeField(&preimage, []byte(legacyV29ManualReviewDomainV1))
	writeInt32Field(&preimage, 1)
	writeBoolField(&preimage, true)
	writeField(&preimage, []byte(value.PaymentID))
	writeField(&preimage, []byte(value.InvoiceNo))
	writeField(&preimage, []byte(value.OrderID))
	writeField(&preimage, []byte("MANUAL_REVIEW"))
	writeInt64Field(&preimage, value.InvoiceVersion)
	writeField(&preimage, []byte(value.Network))
	writeField(&preimage, []byte(value.Asset))
	writeField(&preimage, []byte(value.TokenContract))
	writeField(&preimage, []byte(value.Address))
	writeField(&preimage, []byte(value.ExpectedAmountAtomic))
	writeField(&preimage, []byte(value.ReceivedAmountAtomic))
	writeField(&preimage, []byte(value.ConfirmedAmountAtomic))
	writeInt64Field(&preimage, value.PaidAt.UnixMicro())
	writeBoolField(&preimage, true)
	writeField(&preimage, []byte(value.FindingNo))
	writeField(&preimage, []byte(value.FindingType))
	writeField(&preimage, []byte(value.ReasonCode))
	writeField(&preimage, value.PriorPaidOutboxID[:])
	writeInt64Field(&preimage, value.PriorPaidOutboxAggregateVersion)
	writeField(&preimage, []byte(value.PriorPaidOutboxState))
	writeOptionalTimestamp(&preimage, value.PaidOutboxSupersededAt)
	writeBoolField(&preimage, value.PaidOutboxMayHaveEscaped)
	writeField(&preimage, []byte(uncertainty))
	writeField(&preimage, value.EvidenceSHA256[:])
	writeField(&preimage, []byte(value.ManualReviewCaseNo))
	return finishRow(&preimage), nil
}

func (value LegacyV29ManualReviewV1) schema56SemanticPayload() (SemanticPayloadBinding, error) {
	encoded, err := EncodeLegacyV29ManualReviewV1(value)
	return SemanticPayloadBinding{
		EventType:        "payment.manual_review",
		ContractVersion:  1,
		AggregateVersion: value.InvoiceVersion,
		Digest:           encoded.Digest,
	}, err
}

func validateLegacyV29ManualReview(value LegacyV29ManualReviewV1) error {
	expected, expectedValid := parseAtomicAmount(value.ExpectedAmountAtomic)
	received, receivedValid := parseAtomicAmount(value.ReceivedAmountAtomic)
	confirmed, confirmedValid := parseAtomicAmount(value.ConfirmedAmountAtomic)
	if !validPrefixedULID(value.PaymentID, "pi_") ||
		!validPrefixedULID(value.InvoiceNo, "inv_") ||
		!validUTF8Characters(value.OrderID, 1, 128) || value.InvoiceVersion < 2 ||
		!validNetwork(value.Network) || !validNetwork(value.Asset) ||
		!validUTF8Characters(value.TokenContract, 1, 96) ||
		!validUTF8Characters(value.Address, 1, 96) ||
		!expectedValid || !receivedValid || !confirmedValid ||
		expected.Cmp(received) != 0 || received.Cmp(confirmed) != 0 ||
		!validTimestamp(value.PaidAt) ||
		!validPublicID(value.FindingNo, "pfr_") ||
		!validFindingReason(value.FindingType, value.ReasonCode) ||
		!value.PriorPaidOutboxID.Valid() || value.PriorPaidOutboxAggregateVersion < 1 ||
		!validPriorPaidOutboxState(value.PriorPaidOutboxState) ||
		!canonicalOptionalTimestamp(value.PaidOutboxSupersededAt) ||
		!value.EvidenceSHA256.Valid() ||
		!validPublicID(value.ManualReviewCaseNo, "case_") {
		return ErrInvalidProjection
	}
	if value.PriorPaidOutboxState == "PUBLISHED" {
		if value.PaidOutboxSupersededAt.Valid || !value.PaidOutboxMayHaveEscaped {
			return ErrInvalidProjection
		}
	} else if !value.PaidOutboxSupersededAt.Valid {
		return ErrInvalidProjection
	}
	if !value.PaidOutboxMayHaveEscaped && value.PriorPaidOutboxState != "PENDING" {
		return ErrInvalidProjection
	}
	return nil
}

func validPrefixedULID(value, prefix string) bool {
	if len(value) != len(prefix)+26 || !strings.HasPrefix(value, prefix) {
		return false
	}
	for index := len(prefix); index < len(value); index++ {
		if !isCrockfordUpper(value[index]) {
			return false
		}
	}
	return true
}

func isCrockfordUpper(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'A' && value <= 'H' ||
		value >= 'J' && value <= 'K' || value >= 'M' && value <= 'N' ||
		value >= 'P' && value <= 'T' || value >= 'V' && value <= 'Z'
}

func validUTF8Characters(value string, minimum, maximum int) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') &&
		utf8.RuneCountInString(value) >= minimum && utf8.RuneCountInString(value) <= maximum
}

func validFindingReason(findingType, reasonCode string) bool {
	switch findingType {
	case "LATE_FINALITY_CONTRADICTION":
		return reasonCode == "V29_LATE_FINALITY_CONTRADICTION"
	case "CANONICAL_REORG_CONFLICT":
		return reasonCode == "V29_CANONICAL_REORG_CONFLICT"
	case "ADDITIONAL_EXACT_TRANSFER":
		return reasonCode == "V29_ADDITIONAL_EXACT_TRANSFER"
	default:
		return false
	}
}

func validPriorPaidOutboxState(value string) bool {
	switch value {
	case "PENDING", "FAILED", "PROCESSING", "PUBLISHED", "DEAD":
		return true
	default:
		return false
	}
}

func writeBoolField(destination *bytes.Buffer, value bool) {
	encoded := byte(0)
	if value {
		encoded = 1
	}
	writeField(destination, []byte{encoded})
}
