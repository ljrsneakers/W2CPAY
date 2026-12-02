package schema56projection

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	outboxLogicalDomainV1   = "W2CPAY_SCHEMA56_OUTBOX_LOGICAL_V1\x00"
	priorPaidOutboxDomainV1 = "W2CPAY_SCHEMA56_PRIOR_PAID_OUTBOX_ROW_V1\x00"
	fulfillmentHoldDomainV1 = "W2CPAY_SCHEMA56_FULFILLMENT_HOLD_ROW_V1\x00"
)

type OptionalTimestamp struct {
	Value time.Time
	Valid bool
}

type RowEncoding struct {
	Preimage []byte
	Digest   Digest
}

// WARNING: the Outbox and Hold codecs below are dark-candidate work, not a
// frozen Schema56 ABI. A future owner-side builder must derive the semantic
// payload digest and cross-table identities from authoritative rows. Terminal
// containment also needs independent webhook event/delivery/attempt set
// projections before these encodings can authorize an effect bundle.

// LogicalOutbox binds event identity and payload semantics while deliberately
// excluding the mutable dispatch state. Payload is a package-sealed interface:
// callers cannot inject an opaque digest in place of a reviewed typed codec.
type LogicalOutbox struct {
	ID               UUID
	EventID          string
	AggregateType    string
	AggregateID      UUID
	AggregateVersion int64
	CreatedAt        time.Time
	Payload          SemanticPayload
}

// SemanticPayloadBinding is derived by a reviewed typed payload codec. The
// aggregate version is validation-only: it prevents an outer Outbox identity
// from being paired with payload bytes for a different Invoice version.
type SemanticPayloadBinding struct {
	EventType        string
	ContractVersion  int32
	AggregateVersion int64
	Digest           Digest
}

// SemanticPayload is sealed by its unexported method. Other packages can use
// reviewed implementations from this package but cannot provide their own
// event type, contract version, aggregate binding or opaque digest.
type SemanticPayload interface {
	schema56SemanticPayload() (SemanticPayloadBinding, error)
}

func EncodeLogicalOutbox(value LogicalOutbox) (RowEncoding, error) {
	encoded, _, err := encodeLogicalOutbox(value)
	return encoded, err
}

func encodeLogicalOutbox(value LogicalOutbox) (RowEncoding, string, error) {
	if value.Payload == nil {
		return RowEncoding{}, "", ErrInvalidProjection
	}
	payload, err := value.Payload.schema56SemanticPayload()
	if err != nil {
		return RowEncoding{}, "", ErrInvalidProjection
	}
	if !value.ID.Valid() || !value.AggregateID.Valid() ||
		!validPublicID(value.EventID, "evt_") ||
		value.AggregateType != "INVOICE" ||
		!validCumulativePaymentEventType(payload.EventType) ||
		value.AggregateVersion < 1 || value.AggregateVersion != payload.AggregateVersion ||
		!validSemanticPayloadContract(payload.EventType, payload.ContractVersion) ||
		!payload.Digest.Valid() ||
		!validTimestamp(value.CreatedAt) {
		return RowEncoding{}, "", ErrInvalidProjection
	}
	var preimage bytes.Buffer
	writeField(&preimage, []byte(outboxLogicalDomainV1))
	writeField(&preimage, value.ID[:])
	writeField(&preimage, []byte(value.EventID))
	writeField(&preimage, []byte(value.AggregateType))
	writeField(&preimage, value.AggregateID[:])
	writeInt64Field(&preimage, value.AggregateVersion)
	writeField(&preimage, []byte(payload.EventType))
	writeInt32Field(&preimage, payload.ContractVersion)
	writeField(&preimage, payload.Digest[:])
	writeInt64Field(&preimage, value.CreatedAt.UnixMicro())
	return finishRow(&preimage), payload.EventType, nil
}

type PriorPaidOutbox struct {
	LogicalOutbox LogicalOutbox
	State         string
	AttemptCount  int32
	AvailableAt   time.Time
	LockedBy      OptionalUUID
	LockedUntil   OptionalTimestamp
	LastErrorCode OptionalText
	PublishedAt   OptionalTimestamp
}

func EncodePriorPaidOutbox(value PriorPaidOutbox) (RowEncoding, error) {
	logical, eventType, err := encodeLogicalOutbox(value.LogicalOutbox)
	if err != nil || eventType != "payment.paid" || value.AttemptCount < 0 ||
		!validTimestamp(value.AvailableAt) ||
		!canonicalOptionalUUID(value.LockedBy) ||
		!canonicalOptionalTimestamp(value.LockedUntil) ||
		!canonicalOptionalReasonCode(value.LastErrorCode) ||
		!canonicalOptionalTimestamp(value.PublishedAt) ||
		value.LockedBy.Valid != value.LockedUntil.Valid {
		return RowEncoding{}, ErrInvalidProjection
	}
	switch value.State {
	case "PROCESSING":
		if !value.LockedBy.Valid || value.PublishedAt.Valid {
			return RowEncoding{}, ErrInvalidProjection
		}
	case "PUBLISHED":
		if value.LockedBy.Valid || !value.PublishedAt.Valid {
			return RowEncoding{}, ErrInvalidProjection
		}
	case "PENDING", "FAILED", "DEAD":
		if value.LockedBy.Valid || value.PublishedAt.Valid {
			return RowEncoding{}, ErrInvalidProjection
		}
	default:
		return RowEncoding{}, ErrInvalidProjection
	}
	var preimage bytes.Buffer
	writeField(&preimage, []byte(priorPaidOutboxDomainV1))
	writeField(&preimage, logical.Digest[:])
	writeField(&preimage, []byte(value.State))
	writeInt32Field(&preimage, value.AttemptCount)
	writeInt64Field(&preimage, value.AvailableAt.UnixMicro())
	writeOptionalUUID(&preimage, value.LockedBy)
	writeOptionalTimestamp(&preimage, value.LockedUntil)
	writeOptionalText(&preimage, value.LastErrorCode)
	writeOptionalTimestamp(&preimage, value.PublishedAt)
	return finishRow(&preimage), nil
}

// RowPristine classifies only the infra.outbox_events row. A caller deciding
// whether publication could have escaped must additionally prove that no
// webhook event, delivery, or attempt exists for the logical event.
func (value PriorPaidOutbox) RowPristine() bool {
	return value.State == "PENDING" && value.AttemptCount == 0 &&
		!value.LockedBy.Valid && !value.LockedUntil.Valid &&
		!value.LastErrorCode.Valid && !value.PublishedAt.Valid
}

type FulfillmentHold struct {
	ID                     UUID
	AckID                  string
	InvoiceID              UUID
	MerchantID             UUID
	StoreID                UUID
	WebhookEventID         OptionalUUID
	WebhookDeliveryID      OptionalUUID
	EventID                OptionalText
	DeliveryID             OptionalText
	InvoiceVersion         int64
	State                  string
	AckDeadline            time.Time
	AcknowledgedAt         OptionalTimestamp
	ManualReviewAt         OptionalTimestamp
	AcknowledgedByAPIKeyID OptionalUUID
	ProcessingResult       OptionalText
	MerchantOrderStatus    OptionalText
	IdempotencyKeyHash     OptionalDigest
	RequestFingerprint     OptionalDigest
	Version                int64
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

func EncodeFulfillmentHold(value FulfillmentHold) (RowEncoding, error) {
	if !value.ID.Valid() || !validAckID(value.AckID) ||
		!value.InvoiceID.Valid() || !value.MerchantID.Valid() || !value.StoreID.Valid() ||
		!canonicalOptionalUUID(value.WebhookEventID) ||
		!canonicalOptionalUUID(value.WebhookDeliveryID) ||
		!canonicalOptionalTextBounded(value.EventID, 40) ||
		!canonicalOptionalTextBounded(value.DeliveryID, 40) ||
		value.InvoiceVersion < 1 || value.Version < 1 ||
		!validTimestamp(value.AckDeadline) ||
		!canonicalOptionalTimestamp(value.AcknowledgedAt) ||
		!canonicalOptionalTimestamp(value.ManualReviewAt) ||
		!canonicalOptionalUUID(value.AcknowledgedByAPIKeyID) ||
		!canonicalOptionalTextBounded(value.ProcessingResult, 24) ||
		!canonicalOptionalTextBounded(value.MerchantOrderStatus, 64) ||
		!canonicalOptionalDigest(value.IdempotencyKeyHash) ||
		!canonicalOptionalDigest(value.RequestFingerprint) ||
		!validTimestamp(value.CreatedAt) || !validTimestamp(value.UpdatedAt) ||
		!value.AckDeadline.After(value.CreatedAt) || value.UpdatedAt.Before(value.CreatedAt) {
		return RowEncoding{}, ErrInvalidProjection
	}
	boundWebhook := value.WebhookEventID.Valid && value.WebhookDeliveryID.Valid &&
		value.EventID.Valid && value.DeliveryID.Valid &&
		validPublicID(value.EventID.Value, "evt_") &&
		validPublicID(value.DeliveryID.Value, "whd_")
	unboundWebhook := !value.WebhookEventID.Valid && !value.WebhookDeliveryID.Valid &&
		!value.EventID.Valid && !value.DeliveryID.Valid
	if !boundWebhook && !unboundWebhook {
		return RowEncoding{}, ErrInvalidProjection
	}
	ackComplete := value.AcknowledgedAt.Valid && value.AcknowledgedByAPIKeyID.Valid &&
		value.ProcessingResult.Valid && value.MerchantOrderStatus.Valid &&
		value.IdempotencyKeyHash.Valid && value.RequestFingerprint.Valid
	ackAbsent := !value.AcknowledgedAt.Valid && !value.AcknowledgedByAPIKeyID.Valid &&
		!value.ProcessingResult.Valid && !value.MerchantOrderStatus.Valid &&
		!value.IdempotencyKeyHash.Valid && !value.RequestFingerprint.Valid
	if value.AcknowledgedAt.Valid && value.AcknowledgedAt.Value.Before(value.CreatedAt) ||
		value.AcknowledgedAt.Valid && !value.AcknowledgedAt.Value.Before(value.AckDeadline) ||
		value.AcknowledgedAt.Valid && value.AcknowledgedAt.Value.After(value.UpdatedAt) ||
		value.ManualReviewAt.Valid && value.ManualReviewAt.Value.Before(value.CreatedAt) ||
		value.ManualReviewAt.Valid && value.ManualReviewAt.Value.After(value.UpdatedAt) ||
		value.ProcessingResult.Valid && !validProcessingResult(value.ProcessingResult.Value) ||
		value.MerchantOrderStatus.Valid && !validMerchantOrderStatus(value.MerchantOrderStatus.Value) {
		return RowEncoding{}, ErrInvalidProjection
	}
	if ackComplete && !boundWebhook {
		return RowEncoding{}, ErrInvalidProjection
	}
	switch value.State {
	case "HOLD_PENDING":
		if !ackAbsent || value.ManualReviewAt.Valid {
			return RowEncoding{}, ErrInvalidProjection
		}
	case "ACKNOWLEDGED":
		if value.Version < 2 || !ackComplete || value.ManualReviewAt.Valid || value.ProcessingResult.Value == "REJECTED" {
			return RowEncoding{}, ErrInvalidProjection
		}
	case "MANUAL_REVIEW":
		if value.Version < 2 || !value.ManualReviewAt.Valid || (!ackComplete && !ackAbsent) ||
			ackComplete && value.ManualReviewAt.Value.Before(value.AcknowledgedAt.Value) {
			return RowEncoding{}, ErrInvalidProjection
		}
	default:
		return RowEncoding{}, ErrInvalidProjection
	}

	var preimage bytes.Buffer
	writeField(&preimage, []byte(fulfillmentHoldDomainV1))
	writeField(&preimage, value.ID[:])
	writeField(&preimage, []byte(value.AckID))
	writeField(&preimage, value.InvoiceID[:])
	writeField(&preimage, value.MerchantID[:])
	writeField(&preimage, value.StoreID[:])
	writeOptionalUUID(&preimage, value.WebhookEventID)
	writeOptionalUUID(&preimage, value.WebhookDeliveryID)
	writeOptionalText(&preimage, value.EventID)
	writeOptionalText(&preimage, value.DeliveryID)
	writeInt64Field(&preimage, value.InvoiceVersion)
	writeField(&preimage, []byte(value.State))
	writeInt64Field(&preimage, value.AckDeadline.UnixMicro())
	writeOptionalTimestamp(&preimage, value.AcknowledgedAt)
	writeOptionalTimestamp(&preimage, value.ManualReviewAt)
	writeOptionalUUID(&preimage, value.AcknowledgedByAPIKeyID)
	writeOptionalText(&preimage, value.ProcessingResult)
	writeOptionalText(&preimage, value.MerchantOrderStatus)
	writeOptionalDigest(&preimage, value.IdempotencyKeyHash)
	writeOptionalDigest(&preimage, value.RequestFingerprint)
	writeInt64Field(&preimage, value.Version)
	writeInt64Field(&preimage, value.CreatedAt.UnixMicro())
	writeInt64Field(&preimage, value.UpdatedAt.UnixMicro())
	return finishRow(&preimage), nil
}

func finishRow(preimage *bytes.Buffer) RowEncoding {
	encoded := append([]byte(nil), preimage.Bytes()...)
	return RowEncoding{Preimage: encoded, Digest: Digest(sha256.Sum256(encoded))}
}

func canonicalOptionalTimestamp(value OptionalTimestamp) bool {
	return (value.Valid && validTimestamp(value.Value)) || (!value.Valid && value.Value.IsZero())
}

func canonicalOptionalTextBounded(value OptionalText, maximum int) bool {
	return canonicalOptionalText(value) && (!value.Valid || validText(value.Value, 1, maximum))
}

func canonicalOptionalReasonCode(value OptionalText) bool {
	if !canonicalOptionalText(value) {
		return false
	}
	if !value.Valid {
		return true
	}
	if len(value.Value) > 64 || !isASCIIUpperNumeric(value.Value[0]) {
		return false
	}
	for index := 1; index < len(value.Value); index++ {
		character := value.Value[index]
		if !isASCIIUpperNumeric(character) && character != '_' && character != '.' &&
			character != ':' && character != '-' {
			return false
		}
	}
	return true
}

func writeOptionalTimestamp(destination *bytes.Buffer, value OptionalTimestamp) {
	if !value.Valid {
		writeNull(destination)
		return
	}
	writeInt64Field(destination, value.Value.UnixMicro())
}

func validText(value string, minimum, maximum int) bool {
	return len(value) >= minimum && len(value) <= maximum &&
		utf8.ValidString(value) && !strings.ContainsRune(value, '\x00')
}

func validAckID(value string) bool {
	return len(value) == 69 && strings.HasPrefix(value, "fack_") && isLowerHex(value[5:], 64)
}

func validPublicID(value, prefix string) bool {
	return len(value) == len(prefix)+32 && strings.HasPrefix(value, prefix) &&
		isLowerHex(value[len(prefix):], 32)
}

func validCumulativePaymentEventType(value string) bool {
	switch value {
	case "payment.partial", "payment.paid", "payment.overpaid", "payment.manual_review":
		return true
	default:
		return false
	}
}

func validSemanticPayloadContract(eventType string, version int32) bool {
	switch eventType {
	case "payment.paid", "payment.manual_review":
		return version == 1 || version == 2
	case "payment.partial", "payment.overpaid":
		return version == 2
	default:
		return false
	}
}

func validProcessingResult(value string) bool {
	return value == "ACCEPTED" || value == "REJECTED" || value == "DUPLICATE"
}

func validMerchantOrderStatus(value string) bool {
	if len(value) == 0 || len(value) > 64 || !isASCIIAlphaNumeric(value[0]) {
		return false
	}
	for index := 1; index < len(value); index++ {
		character := value[index]
		if !isASCIIAlphaNumeric(character) && character != '_' && character != '.' &&
			character != ':' && character != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlphaNumeric(value byte) bool {
	return value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z' ||
		value >= '0' && value <= '9'
}

func isASCIIUpperNumeric(value byte) bool {
	return value >= 'A' && value <= 'Z' || value >= '0' && value <= '9'
}
