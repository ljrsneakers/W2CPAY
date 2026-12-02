package schema56projection

import (
	"bytes"
	"encoding/hex"
	"time"
)

const (
	exactPaidOutboxRowDomainV1               = "W2CPAY_V28_EXACT_PAID_OUTBOX_ROW_V1\x00"
	exactPaidDetectedOutboxPayloadDomainV1   = "W2CPAY_V28_EXACT_PAID_DETECTED_PAYLOAD_V1\x00"
	exactPaidConfirmingOutboxPayloadDomainV1 = "W2CPAY_V28_EXACT_PAID_CONFIRMING_PAYLOAD_V1\x00"
)

// ExactPaidOutboxSetFieldsV1 contains only locked source facts and the six
// pre-generated immutable public identities. Event type, status, versions,
// funding outcome, paid_at and the pristine dispatch creation state are
// code-owned by EncodeV28ExactPaidOutboxSetV1.
type ExactPaidOutboxSetFieldsV1 struct {
	DetectedOutboxID       UUID
	ConfirmingOutboxID     UUID
	PaidOutboxID           UUID
	DetectedEventID        string
	ConfirmingEventID      string
	PaidEventID            string
	InvoiceID              UUID
	PaymentID              string
	InvoiceNo              string
	OrderID                string
	PreviousInvoiceVersion int64
	Network                string
	Asset                  string
	TokenContract          string
	Address                string
	ExpectedAmountAtomic   string
	TxID                   string
	EventIndex             int32
	BlockNumber            int64
	BlockTimestamp         time.Time
	OwnerTime              time.Time
}

type ExactPaidOutboxSetEncodingV1 struct {
	DetectedPayload   RowEncoding
	ConfirmingPayload RowEncoding
	PaidPayload       RowEncoding
	Detected          RowEncoding
	Confirming        RowEncoding
	Paid              RowEncoding
}

type exactPaidOutboxStageV1 struct {
	OutboxID       UUID
	EventID        string
	Status         string
	EventType      string
	InvoiceVersion int64
}

// EncodeV28ExactPaidOutboxSetV1 derives the immutable three-generation Outbox
// set. Its row digests deliberately exclude mutable dispatch state; a future
// owner must nevertheless create each row as PENDING, attempt_count=0,
// available_at=created_at=OwnerTime, with every lease/error/published field
// NULL, in the same transaction that stores these immutable projections.
func EncodeV28ExactPaidOutboxSetV1(fields ExactPaidOutboxSetFieldsV1) (ExactPaidOutboxSetEncodingV1, error) {
	if !validExactPaidOutboxFieldsV1(fields) {
		return ExactPaidOutboxSetEncodingV1{}, ErrInvalidProjection
	}
	stages := [3]exactPaidOutboxStageV1{
		{
			OutboxID:       fields.DetectedOutboxID,
			EventID:        fields.DetectedEventID,
			Status:         "DETECTED",
			EventType:      "payment.detected",
			InvoiceVersion: fields.PreviousInvoiceVersion + 1,
		},
		{
			OutboxID:       fields.ConfirmingOutboxID,
			EventID:        fields.ConfirmingEventID,
			Status:         "CONFIRMING",
			EventType:      "payment.confirming",
			InvoiceVersion: fields.PreviousInvoiceVersion + 2,
		},
		{
			OutboxID:       fields.PaidOutboxID,
			EventID:        fields.PaidEventID,
			Status:         "PAID",
			EventType:      "payment.paid",
			InvoiceVersion: fields.PreviousInvoiceVersion + 3,
		},
	}
	detectedPayload := encodeExactPaidNonterminalOutboxPayloadV1(fields, stages[0], exactPaidDetectedOutboxPayloadDomainV1)
	confirmingPayload := encodeExactPaidNonterminalOutboxPayloadV1(fields, stages[1], exactPaidConfirmingOutboxPayloadDomainV1)
	paidPayload, err := EncodeLegacyV28PaidFundingFactV1(LegacyV28PaidFundingFactV1{
		Common: exactPaidOutboxLegacyPaidCommonV1(fields, stages[2]),
	})
	if err != nil {
		return ExactPaidOutboxSetEncodingV1{}, ErrInvalidProjection
	}
	return ExactPaidOutboxSetEncodingV1{
		DetectedPayload:   detectedPayload,
		ConfirmingPayload: confirmingPayload,
		PaidPayload:       paidPayload,
		Detected:          encodeExactPaidLogicalOutboxV1(fields, stages[0], detectedPayload.Digest),
		Confirming:        encodeExactPaidLogicalOutboxV1(fields, stages[1], confirmingPayload.Digest),
		Paid:              encodeExactPaidLogicalOutboxV1(fields, stages[2], paidPayload.Digest),
	}, nil
}

func validExactPaidOutboxFieldsV1(fields ExactPaidOutboxSetFieldsV1) bool {
	var txID [32]byte
	_, amountOK := parseExactPaidNonnegativeAtomic(fields.ExpectedAmountAtomic, false)
	_, txIDErr := hex.Decode(txID[:], []byte(fields.TxID))
	_, addressOK := decodePublicTRONAddress(fields.Address)
	return fields.InvoiceID.Valid() && exactPaidOutboxIDsUnique(fields) &&
		validPublicID(fields.DetectedEventID, "evt_") &&
		validPublicID(fields.ConfirmingEventID, "evt_") &&
		validPublicID(fields.PaidEventID, "evt_") &&
		fields.DetectedEventID != fields.ConfirmingEventID &&
		fields.DetectedEventID != fields.PaidEventID &&
		fields.ConfirmingEventID != fields.PaidEventID &&
		validPrefixedULID(fields.PaymentID, "pi_") && validPrefixedULID(fields.InvoiceNo, "inv_") &&
		validUTF8Characters(fields.OrderID, 1, 128) &&
		fields.PreviousInvoiceVersion >= 1 &&
		fields.PreviousInvoiceVersion <= exactPaidInvoiceMaximumVersion-3 &&
		fields.Network == "TRON" && fields.Asset == "USDT" &&
		fields.TokenContract == publicTransactionTokenContract && addressOK && amountOK &&
		len(fields.TxID) == 64 && txIDErr == nil && fields.TxID == hex.EncodeToString(txID[:]) &&
		fields.EventIndex >= 0 && fields.BlockNumber >= 0 &&
		validTimestamp(fields.BlockTimestamp) && validTimestamp(fields.OwnerTime) &&
		!fields.BlockTimestamp.After(fields.OwnerTime)
}

func exactPaidOutboxIDsUnique(fields ExactPaidOutboxSetFieldsV1) bool {
	values := [...]UUID{fields.InvoiceID, fields.DetectedOutboxID, fields.ConfirmingOutboxID, fields.PaidOutboxID}
	seen := make(map[UUID]struct{}, len(values))
	for _, value := range values {
		if !value.Valid() {
			return false
		}
		if _, exists := seen[value]; exists {
			return false
		}
		seen[value] = struct{}{}
	}
	return true
}

func exactPaidOutboxLegacyPaidCommonV1(fields ExactPaidOutboxSetFieldsV1, stage exactPaidOutboxStageV1) LegacyV28PaidCommon {
	return LegacyV28PaidCommon{
		PaymentID:            fields.PaymentID,
		InvoiceNo:            fields.InvoiceNo,
		OrderID:              fields.OrderID,
		InvoiceVersion:       stage.InvoiceVersion,
		Network:              fields.Network,
		Asset:                fields.Asset,
		TokenContract:        fields.TokenContract,
		Address:              fields.Address,
		ExpectedAmountAtomic: fields.ExpectedAmountAtomic,
		ReceivedAmountAtomic: fields.ExpectedAmountAtomic,
		TxID:                 fields.TxID,
		EventIndex:           fields.EventIndex,
		BlockNumber:          fields.BlockNumber,
		BlockTimestamp:       fields.BlockTimestamp,
		PaidAt:               fields.OwnerTime,
	}
}

func encodeExactPaidNonterminalOutboxPayloadV1(fields ExactPaidOutboxSetFieldsV1, stage exactPaidOutboxStageV1, domain string) RowEncoding {
	var txID [32]byte
	_, _ = hex.Decode(txID[:], []byte(fields.TxID))
	var preimage bytes.Buffer
	writeField(&preimage, []byte(domain))
	writeInt16Field(&preimage, 1)
	writeField(&preimage, []byte(fields.PaymentID))
	writeField(&preimage, []byte(fields.InvoiceNo))
	writeField(&preimage, []byte(fields.OrderID))
	writeField(&preimage, []byte(stage.Status))
	writeField(&preimage, []byte("EXACT"))
	writeInt64Field(&preimage, stage.InvoiceVersion)
	writeField(&preimage, []byte(fields.Network))
	writeField(&preimage, []byte(fields.Asset))
	writeField(&preimage, []byte(fields.TokenContract))
	writeField(&preimage, []byte(fields.Address))
	writeField(&preimage, []byte(fields.ExpectedAmountAtomic))
	writeField(&preimage, []byte(fields.ExpectedAmountAtomic))
	writeField(&preimage, txID[:])
	writeInt32Field(&preimage, fields.EventIndex)
	writeInt64Field(&preimage, fields.BlockNumber)
	writeInt64Field(&preimage, fields.BlockTimestamp.UnixMicro())
	writeNull(&preimage)
	return finishRow(&preimage)
}

func encodeExactPaidLogicalOutboxV1(fields ExactPaidOutboxSetFieldsV1, stage exactPaidOutboxStageV1, payloadDigest Digest) RowEncoding {
	var preimage bytes.Buffer
	writeField(&preimage, []byte(exactPaidOutboxRowDomainV1))
	writeField(&preimage, []byte(stage.Status))
	writeField(&preimage, stage.OutboxID[:])
	writeField(&preimage, []byte(stage.EventID))
	writeField(&preimage, []byte("INVOICE"))
	writeField(&preimage, fields.InvoiceID[:])
	writeInt64Field(&preimage, stage.InvoiceVersion)
	writeField(&preimage, []byte(stage.EventType))
	writeInt16Field(&preimage, 1)
	writeField(&preimage, payloadDigest[:])
	writeInt64Field(&preimage, fields.OwnerTime.UnixMicro())
	return finishRow(&preimage)
}
