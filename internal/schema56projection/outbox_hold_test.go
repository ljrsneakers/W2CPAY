package schema56projection

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLogicalOutboxGolden(t *testing.T) {
	encoded, err := EncodeLogicalOutbox(validLogicalOutbox())
	if err != nil {
		t.Fatal(err)
	}
	assertEncodingGolden(t, encoded, 213, "60db0df973a9d361fc3f48e1770ea35ccd677810d031f00ce3a928246f587e1a")
}

func TestLogicalOutboxRejectsUnreviewedIdentityOrContract(t *testing.T) {
	base := validLogicalOutbox()
	tests := []struct {
		name   string
		change func(*LogicalOutbox)
	}{
		{"noncanonical event id", func(value *LogicalOutbox) { value.EventID = "evt_01KTEST" }},
		{"wrong aggregate", func(value *LogicalOutbox) { value.AggregateType = "MERCHANT" }},
		{"unreviewed event", func(value *LogicalOutbox) {
			value.Payload = candidateSemanticPayload{eventType: "fulfillment.manual_review", version: 2, aggregateVersion: 7, digest: digestSequence(0)}
		}},
		{"wrong payload contract", func(value *LogicalOutbox) {
			value.Payload = candidateSemanticPayload{eventType: "payment.paid", version: 0, aggregateVersion: 7, digest: digestSequence(0)}
		}},
		{"payload aggregate version mismatch", func(value *LogicalOutbox) { value.AggregateVersion = 8 }},
		{"submicrosecond creation", func(value *LogicalOutbox) { value.CreatedAt = value.CreatedAt.Add(time.Nanosecond) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := base
			test.change(&candidate)
			if _, err := EncodeLogicalOutbox(candidate); !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func TestPriorPaidOutboxPendingGolden(t *testing.T) {
	value := PriorPaidOutbox{
		LogicalOutbox: validLogicalOutbox(),
		State:         "PENDING",
		AvailableAt:   time.UnixMicro(1_700_000_000_100_000).UTC(),
	}
	encoded, err := EncodePriorPaidOutbox(value)
	if err != nil {
		t.Fatal(err)
	}
	assertEncodingGolden(t, encoded, 128, "f66a5b8a8d244406bd368ce8a24f14475208fec6678c246752c53daa629c38c2")
	if !value.RowPristine() {
		t.Fatal("fresh PENDING row was not classified as row-pristine")
	}
}

func TestPriorPaidOutboxRejectsNonCanonicalLifecycle(t *testing.T) {
	base := PriorPaidOutbox{
		LogicalOutbox: validLogicalOutbox(),
		State:         "PENDING",
		AvailableAt:   time.UnixMicro(1_700_000_000_100_000).UTC(),
	}
	tests := []struct {
		name   string
		change func(*PriorPaidOutbox)
	}{
		{"published without timestamp", func(value *PriorPaidOutbox) { value.State = "PUBLISHED" }},
		{"processing without lease", func(value *PriorPaidOutbox) { value.State = "PROCESSING" }},
		{"pending with lease", func(value *PriorPaidOutbox) {
			value.LockedBy = OptionalUUID{Value: mustUUID("018f1234-5678-7abc-8def-0123456789b3"), Valid: true}
			value.LockedUntil = OptionalTimestamp{Value: time.UnixMicro(1_700_000_000_200_000).UTC(), Valid: true}
		}},
		{"half lease", func(value *PriorPaidOutbox) {
			value.LockedBy = OptionalUUID{Value: mustUUID("018f1234-5678-7abc-8def-0123456789b3"), Valid: true}
		}},
		{"hidden timestamp", func(value *PriorPaidOutbox) {
			value.PublishedAt.Value = time.UnixMicro(1_700_000_000_200_000).UTC()
		}},
		{"hidden error", func(value *PriorPaidOutbox) { value.LastErrorCode.Value = "HIDDEN" }},
		{"submicrosecond", func(value *PriorPaidOutbox) {
			value.AvailableAt = value.AvailableAt.Add(time.Nanosecond)
		}},
		{"not a paid event", func(value *PriorPaidOutbox) {
			value.LogicalOutbox.Payload = candidateSemanticPayload{eventType: "payment.partial", version: 2, aggregateVersion: 7, digest: digestSequence(0)}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := base
			test.change(&candidate)
			if _, err := EncodePriorPaidOutbox(candidate); !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func TestFulfillmentHoldAcknowledgedGolden(t *testing.T) {
	encoded, err := EncodeFulfillmentHold(validAcknowledgedHold())
	if err != nil {
		t.Fatal(err)
	}
	assertEncodingGolden(t, encoded, 527, "d6abec81e3ff2c3c0b3431a7b10eb5558b3146251ac32f9397a11a1b374aaea3")
}

func TestFulfillmentHoldDigestChangesForEveryAcknowledgementField(t *testing.T) {
	base := validAcknowledgedHold()
	encoded, err := EncodeFulfillmentHold(base)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		change func(*FulfillmentHold)
	}{
		{"acknowledged time", func(value *FulfillmentHold) {
			value.AcknowledgedAt.Value = value.AcknowledgedAt.Value.Add(-time.Microsecond)
		}},
		{"api key", func(value *FulfillmentHold) {
			value.AcknowledgedByAPIKeyID.Value = mustUUID("018f1234-5678-7abc-8def-0123456789b3")
		}},
		{"processing result", func(value *FulfillmentHold) { value.ProcessingResult.Value = "DUPLICATE" }},
		{"merchant status", func(value *FulfillmentHold) { value.MerchantOrderStatus.Value = "completed" }},
		{"idempotency digest", func(value *FulfillmentHold) { value.IdempotencyKeyHash.Value[0] ^= 0xff }},
		{"request digest", func(value *FulfillmentHold) { value.RequestFingerprint.Value[0] ^= 0xff }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := base
			test.change(&candidate)
			changed, err := EncodeFulfillmentHold(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if changed.Digest == encoded.Digest {
				t.Fatal("ACK field mutation did not change whole-row digest")
			}
		})
	}
}

func TestFulfillmentHoldRejectsPartialOrMalformedTopology(t *testing.T) {
	base := validAcknowledgedHold()
	tests := []struct {
		name   string
		change func(*FulfillmentHold)
	}{
		{"partial webhook binding", func(value *FulfillmentHold) { value.DeliveryID = OptionalText{} }},
		{"incomplete acknowledgement", func(value *FulfillmentHold) { value.RequestFingerprint = OptionalDigest{} }},
		{"bad ack id", func(value *FulfillmentHold) { value.AckID = "fack_public" }},
		{"bad merchant status", func(value *FulfillmentHold) { value.MerchantOrderStatus.Value = "has space" }},
		{"manual review timestamp on ACK", func(value *FulfillmentHold) {
			value.ManualReviewAt = OptionalTimestamp{Value: value.UpdatedAt, Valid: true}
		}},
		{"rejected cannot be ACK", func(value *FulfillmentHold) { value.ProcessingResult.Value = "REJECTED" }},
		{"ack time at deadline", func(value *FulfillmentHold) { value.AcknowledgedAt.Value = value.AckDeadline }},
		{"ack time after update", func(value *FulfillmentHold) { value.AcknowledgedAt.Value = value.UpdatedAt.Add(time.Microsecond) }},
		{"hidden optional digest", func(value *FulfillmentHold) {
			value.RequestFingerprint.Valid = false
		}},
		{"deadline not after creation", func(value *FulfillmentHold) { value.AckDeadline = value.CreatedAt }},
		{"ack state at creation version", func(value *FulfillmentHold) { value.Version = 1 }},
		{"manual review before acknowledgement", func(value *FulfillmentHold) {
			value.State = "MANUAL_REVIEW"
			value.ManualReviewAt = OptionalTimestamp{Value: value.AcknowledgedAt.Value.Add(-time.Microsecond), Valid: true}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := base
			test.change(&candidate)
			if _, err := EncodeFulfillmentHold(candidate); !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func validLogicalOutbox() LogicalOutbox {
	return LogicalOutbox{
		ID:               mustUUID("018f1234-5678-7abc-8def-0123456789ab"),
		EventID:          "evt_" + strings.Repeat("33", 16),
		AggregateType:    "INVOICE",
		AggregateID:      mustUUID("018f1234-5678-7abc-8def-0123456789ac"),
		AggregateVersion: 7,
		CreatedAt:        time.UnixMicro(1_700_000_000_000_000).UTC(),
		Payload: candidateSemanticPayload{
			eventType:        "payment.paid",
			version:          2,
			aggregateVersion: 7,
			digest:           digestSequence(0),
		},
	}
}

// candidateSemanticPayload exists only in tests. Other packages cannot
// implement SemanticPayload because its method is package-private.
type candidateSemanticPayload struct {
	eventType        string
	version          int32
	aggregateVersion int64
	digest           Digest
}

func (value candidateSemanticPayload) schema56SemanticPayload() (SemanticPayloadBinding, error) {
	return SemanticPayloadBinding{
		EventType:        value.eventType,
		ContractVersion:  value.version,
		AggregateVersion: value.aggregateVersion,
		Digest:           value.digest,
	}, nil
}

func validAcknowledgedHold() FulfillmentHold {
	return FulfillmentHold{
		ID:                     mustUUID("018f1234-5678-7abc-8def-0123456789ad"),
		AckID:                  "fack_" + strings.Repeat("11", 32),
		InvoiceID:              mustUUID("018f1234-5678-7abc-8def-0123456789ab"),
		MerchantID:             mustUUID("018f1234-5678-7abc-8def-0123456789ae"),
		StoreID:                mustUUID("018f1234-5678-7abc-8def-0123456789af"),
		WebhookEventID:         OptionalUUID{Value: mustUUID("018f1234-5678-7abc-8def-0123456789b0"), Valid: true},
		WebhookDeliveryID:      OptionalUUID{Value: mustUUID("018f1234-5678-7abc-8def-0123456789b1"), Valid: true},
		EventID:                OptionalText{Value: "evt_" + strings.Repeat("33", 16), Valid: true},
		DeliveryID:             OptionalText{Value: "whd_" + strings.Repeat("44", 16), Valid: true},
		InvoiceVersion:         7,
		State:                  "ACKNOWLEDGED",
		AckDeadline:            time.UnixMicro(1_700_000_100_000_000).UTC(),
		AcknowledgedAt:         OptionalTimestamp{Value: time.UnixMicro(1_700_000_000_200_000).UTC(), Valid: true},
		AcknowledgedByAPIKeyID: OptionalUUID{Value: mustUUID("018f1234-5678-7abc-8def-0123456789b2"), Valid: true},
		ProcessingResult:       OptionalText{Value: "ACCEPTED", Valid: true},
		MerchantOrderStatus:    OptionalText{Value: "processing", Valid: true},
		IdempotencyKeyHash:     OptionalDigest{Value: digestSequence(64), Valid: true},
		RequestFingerprint:     OptionalDigest{Value: digestSequence(96), Valid: true},
		Version:                2,
		CreatedAt:              time.UnixMicro(1_700_000_000_000_000).UTC(),
		UpdatedAt:              time.UnixMicro(1_700_000_000_200_000).UTC(),
	}
}

func assertEncodingGolden(t *testing.T, encoded RowEncoding, length int, digest string) {
	t.Helper()
	if got := len(encoded.Preimage); got != length {
		t.Fatalf("preimage length = %d; want %d", got, length)
	}
	if got := hex.EncodeToString(encoded.Digest[:]); got != digest {
		t.Fatalf("digest = %s; want %s", got, digest)
	}
}
