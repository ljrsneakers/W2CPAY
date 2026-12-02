package schema56projection

import (
	"bytes"
	"encoding/hex"
	"time"
)

const exactPaidHistoryRowDomainV1 = "W2CPAY_V28_EXACT_PAID_HISTORY_ROW_V1\x00"

// ExactPaidHistorySetFieldsV1 contains only the common, locked source facts
// needed to derive the three V28 exact-paid History rows. Callers cannot choose
// transitions, reason codes, delayed_detection, per-row clocks, or row order.
type ExactPaidHistorySetFieldsV1 struct {
	DetectedHistoryID       UUID
	ConfirmingHistoryID     UUID
	PaidHistoryID           UUID
	InvoiceID               UUID
	PredecessorStatus       string
	PreviousInvoiceVersion  int64
	AllocationID            UUID
	BlockchainTransactionID UUID
	FinalityDecisionID      UUID
	DiscoveryBatchID        UUID
	WalletComplianceCheckID UUID
	AmountAtomic            string
	TxID                    string
	EventIndex              int32
	BlockNumber             int64
	BlockTimestamp          time.Time
	TransactionFirstSeenAt  time.Time
	InvoiceExpiresAt        time.Time
	OwnerTime               time.Time
}

type ExactPaidHistorySetEncodingV1 struct {
	Detected   RowEncoding
	Confirming RowEncoding
	Paid       RowEncoding
}

type exactPaidHistoryRowV1 struct {
	ID             UUID
	FromStatus     string
	ToStatus       string
	InvoiceVersion int64
	ReasonCode     string
	Delayed        bool
}

// EncodeV28ExactPaidHistorySetV1 derives and encodes the exact three-row
// DETECTED -> CONFIRMING -> PAID History set as one indivisible authority
// projection. The physical JSON snapshot is represented by its twelve typed
// facts; JSON text and key order are never part of the byte ABI.
func EncodeV28ExactPaidHistorySetV1(fields ExactPaidHistorySetFieldsV1) (ExactPaidHistorySetEncodingV1, error) {
	if !validExactPaidHistoryFieldsV1(fields) {
		return ExactPaidHistorySetEncodingV1{}, ErrInvalidProjection
	}
	delayed := fields.PredecessorStatus == "EXPIRED" || fields.TransactionFirstSeenAt.After(fields.InvoiceExpiresAt)
	rows := [3]exactPaidHistoryRowV1{
		{
			ID:             fields.DetectedHistoryID,
			FromStatus:     fields.PredecessorStatus,
			ToStatus:       "DETECTED",
			InvoiceVersion: fields.PreviousInvoiceVersion + 1,
			ReasonCode:     "V28_FINALIZED_EXACT_DETECTED",
			Delayed:        delayed,
		},
		{
			ID:             fields.ConfirmingHistoryID,
			FromStatus:     "DETECTED",
			ToStatus:       "CONFIRMING",
			InvoiceVersion: fields.PreviousInvoiceVersion + 2,
			ReasonCode:     "V28_FINALIZED_EXACT_CONFIRMING",
			Delayed:        delayed,
		},
		{
			ID:             fields.PaidHistoryID,
			FromStatus:     "CONFIRMING",
			ToStatus:       "PAID",
			InvoiceVersion: fields.PreviousInvoiceVersion + 3,
			ReasonCode:     "V28_FINALIZED_EXACT_PAID",
			Delayed:        delayed,
		},
	}
	return ExactPaidHistorySetEncodingV1{
		Detected:   encodeExactPaidHistoryRowV1(fields, rows[0]),
		Confirming: encodeExactPaidHistoryRowV1(fields, rows[1]),
		Paid:       encodeExactPaidHistoryRowV1(fields, rows[2]),
	}, nil
}

func validExactPaidHistoryFieldsV1(fields ExactPaidHistorySetFieldsV1) bool {
	var txID [32]byte
	_, amountOK := parseExactPaidNonnegativeAtomic(fields.AmountAtomic, false)
	_, txIDErr := hex.Decode(txID[:], []byte(fields.TxID))
	return (fields.PredecessorStatus == "PENDING" || fields.PredecessorStatus == "EXPIRED") &&
		fields.PreviousInvoiceVersion >= 1 &&
		fields.PreviousInvoiceVersion <= exactPaidInvoiceMaximumVersion-3 &&
		exactPaidHistoryUUIDsUnique(fields) && amountOK &&
		len(fields.TxID) == 64 && txIDErr == nil && fields.TxID == hex.EncodeToString(txID[:]) &&
		fields.EventIndex >= 0 && fields.BlockNumber >= 0 &&
		validTimestamp(fields.BlockTimestamp) && validTimestamp(fields.TransactionFirstSeenAt) &&
		validTimestamp(fields.InvoiceExpiresAt) && validTimestamp(fields.OwnerTime) &&
		!fields.BlockTimestamp.After(fields.TransactionFirstSeenAt) &&
		!fields.TransactionFirstSeenAt.After(fields.OwnerTime) &&
		!fields.BlockTimestamp.After(fields.OwnerTime)
}

func exactPaidHistoryUUIDsUnique(fields ExactPaidHistorySetFieldsV1) bool {
	values := [...]UUID{
		fields.DetectedHistoryID,
		fields.ConfirmingHistoryID,
		fields.PaidHistoryID,
		fields.InvoiceID,
		fields.AllocationID,
		fields.BlockchainTransactionID,
		fields.FinalityDecisionID,
		fields.DiscoveryBatchID,
		fields.WalletComplianceCheckID,
	}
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

func encodeExactPaidHistoryRowV1(fields ExactPaidHistorySetFieldsV1, row exactPaidHistoryRowV1) RowEncoding {
	var txID [32]byte
	_, _ = hex.Decode(txID[:], []byte(fields.TxID))
	var preimage bytes.Buffer
	writeField(&preimage, []byte(exactPaidHistoryRowDomainV1))
	writeField(&preimage, []byte(row.ToStatus))
	writeField(&preimage, row.ID[:])
	writeField(&preimage, fields.InvoiceID[:])
	writeField(&preimage, []byte(row.FromStatus))
	writeField(&preimage, []byte(row.ToStatus))
	writeInt64Field(&preimage, row.InvoiceVersion)
	writeField(&preimage, []byte("CHAIN_EVENT"))
	writeField(&preimage, fields.BlockchainTransactionID[:])
	writeField(&preimage, []byte("SYSTEM"))
	writeNull(&preimage)
	writeField(&preimage, []byte(row.ReasonCode))
	writeNull(&preimage)
	writeInt16Field(&preimage, 1)
	writeField(&preimage, fields.AllocationID[:])
	writeField(&preimage, fields.BlockchainTransactionID[:])
	writeField(&preimage, fields.FinalityDecisionID[:])
	writeField(&preimage, fields.DiscoveryBatchID[:])
	writeField(&preimage, fields.WalletComplianceCheckID[:])
	writeField(&preimage, []byte(fields.AmountAtomic))
	writeField(&preimage, txID[:])
	writeInt32Field(&preimage, fields.EventIndex)
	writeInt64Field(&preimage, fields.BlockNumber)
	writeInt64Field(&preimage, fields.BlockTimestamp.UnixMicro())
	writeExactPaidBool(&preimage, row.Delayed)
	writeInt64Field(&preimage, fields.OwnerTime.UnixMicro())
	return finishRow(&preimage)
}
