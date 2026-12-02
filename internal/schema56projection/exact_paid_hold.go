package schema56projection

import (
	"bytes"
	"time"
)

const exactPaidHoldCreationDomainV1 = "W2CPAY_V28_EXACT_PAID_HOLD_PENDING_CREATION_V1\x00"

// ExactPaidHoldCreationFieldsV1 contains only identities and locked facts that
// exist before the exact-paid owner creates fulfillment.holds. Lifecycle state,
// nullable binding/acknowledgement facts, the Hold version, deadline and row
// timestamps are derived by EncodeV28ExactPaidHoldCreationV1.
type ExactPaidHoldCreationFieldsV1 struct {
	HoldID             UUID
	AckID              string
	InvoiceID          UUID
	MerchantID         UUID
	StoreID            UUID
	PaidInvoiceVersion int64
	OwnerTime          time.Time
}

type ExactPaidHoldCreationEncodingV1 struct {
	Hold        RowEncoding
	AckDeadline time.Time
}

// EncodeV28ExactPaidHoldCreationV1 encodes the complete 22-column physical
// creation snapshot. Mutable lifecycle columns are encoded only in their
// code-owned initial form: HOLD_PENDING, version 1, canonical NULL binding and
// acknowledgement facts, and created_at=updated_at=OwnerTime. This creation
// digest is retained by the immutable outer receipt and must not be recomputed
// from a Hold after webhook binding, acknowledgement or manual review.
func EncodeV28ExactPaidHoldCreationV1(fields ExactPaidHoldCreationFieldsV1) (ExactPaidHoldCreationEncodingV1, error) {
	deadline := fields.OwnerTime.Add(24 * time.Hour)
	if !validExactPaidHoldCreationFieldsV1(fields, deadline) {
		return ExactPaidHoldCreationEncodingV1{}, ErrInvalidProjection
	}

	var preimage bytes.Buffer
	writeField(&preimage, []byte(exactPaidHoldCreationDomainV1))
	writeField(&preimage, fields.HoldID[:])
	writeField(&preimage, []byte(fields.AckID))
	writeField(&preimage, fields.InvoiceID[:])
	writeField(&preimage, fields.MerchantID[:])
	writeField(&preimage, fields.StoreID[:])
	writeNull(&preimage) // webhook_event_id
	writeNull(&preimage) // webhook_delivery_id
	writeNull(&preimage) // event_id
	writeNull(&preimage) // delivery_id
	writeInt64Field(&preimage, fields.PaidInvoiceVersion)
	writeField(&preimage, []byte("HOLD_PENDING"))
	writeInt64Field(&preimage, deadline.UnixMicro())
	writeNull(&preimage) // acknowledged_at
	writeNull(&preimage) // manual_review_at
	writeNull(&preimage) // acknowledged_by_api_key_id
	writeNull(&preimage) // processing_result
	writeNull(&preimage) // merchant_order_status
	writeNull(&preimage) // idempotency_key_hash
	writeNull(&preimage) // request_fingerprint
	writeInt64Field(&preimage, 1)
	writeInt64Field(&preimage, fields.OwnerTime.UnixMicro())
	writeInt64Field(&preimage, fields.OwnerTime.UnixMicro())

	return ExactPaidHoldCreationEncodingV1{
		Hold:        finishRow(&preimage),
		AckDeadline: deadline,
	}, nil
}

func validExactPaidHoldCreationFieldsV1(fields ExactPaidHoldCreationFieldsV1, deadline time.Time) bool {
	identities := [...]UUID{fields.HoldID, fields.InvoiceID, fields.MerchantID, fields.StoreID}
	seen := make(map[UUID]struct{}, len(identities))
	for _, identity := range identities {
		if !identity.Valid() {
			return false
		}
		if _, exists := seen[identity]; exists {
			return false
		}
		seen[identity] = struct{}{}
	}
	return validAckID(fields.AckID) &&
		fields.PaidInvoiceVersion >= 1 && fields.PaidInvoiceVersion <= exactPaidInvoiceMaximumVersion &&
		validTimestamp(fields.OwnerTime) && validTimestamp(deadline) &&
		deadline.After(fields.OwnerTime) && deadline.Sub(fields.OwnerTime) == 24*time.Hour
}
