package schema56projection

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestV28ExactPaidHoldCreationGolden(t *testing.T) {
	encoded, err := EncodeV28ExactPaidHoldCreationV1(exactPaidHoldCreationFixtureV1())
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded.Hold.Preimage) != 324 {
		t.Fatalf("Hold creation preimage length = %d; want 324", len(encoded.Hold.Preimage))
	}
	if got := hex.EncodeToString(encoded.Hold.Digest[:]); got != "2047eb9ccb2b41fdeb88f65fce14f35be1e7464596c4117c32408ebbcb668fc2" {
		t.Fatalf("Hold creation SHA-256 = %s; want frozen golden", got)
	}
}

func TestV28ExactPaidHoldCreationDerivesPristineLifecycle(t *testing.T) {
	fields := exactPaidHoldCreationFixtureV1()
	encoded, err := EncodeV28ExactPaidHoldCreationV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	if !encoded.AckDeadline.Equal(fields.OwnerTime.Add(24 * time.Hour)) {
		t.Fatalf("ack deadline = %s; want owner time plus 24h", encoded.AckDeadline)
	}
	if bytes.Count(encoded.Hold.Preimage, []byte{0xff, 0xff, 0xff, 0xff}) != 11 {
		t.Fatal("creation snapshot lost its eleven canonical NULL fields")
	}
}

func TestV28ExactPaidHoldCreationRejectsSourceDrift(t *testing.T) {
	valid := exactPaidHoldCreationFixtureV1()
	tests := []struct {
		name   string
		change func(*ExactPaidHoldCreationFieldsV1)
	}{
		{"zero hold id", func(value *ExactPaidHoldCreationFieldsV1) { value.HoldID = UUID{} }},
		{"duplicate identity", func(value *ExactPaidHoldCreationFieldsV1) { value.StoreID = value.MerchantID }},
		{"short ack id", func(value *ExactPaidHoldCreationFieldsV1) { value.AckID = "fack_00" }},
		{"uppercase ack id", func(value *ExactPaidHoldCreationFieldsV1) { value.AckID = "fack_" + strings.Repeat("A", 64) }},
		{"zero paid version", func(value *ExactPaidHoldCreationFieldsV1) { value.PaidInvoiceVersion = 0 }},
		{"version overflow", func(value *ExactPaidHoldCreationFieldsV1) {
			value.PaidInvoiceVersion = exactPaidInvoiceMaximumVersion + 1
		}},
		{"submicrosecond owner", func(value *ExactPaidHoldCreationFieldsV1) { value.OwnerTime = value.OwnerTime.Add(time.Nanosecond) }},
		{"deadline year overflow", func(value *ExactPaidHoldCreationFieldsV1) {
			value.OwnerTime = time.Date(9999, 12, 31, 12, 0, 0, 0, time.UTC)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := valid
			test.change(&value)
			if _, err := EncodeV28ExactPaidHoldCreationV1(value); !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func TestV28ExactPaidHoldCreationDeterministic(t *testing.T) {
	fields := exactPaidHoldCreationFixtureV1()
	first, err := EncodeV28ExactPaidHoldCreationV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	second, err := EncodeV28ExactPaidHoldCreationV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	if first.Hold.Digest != second.Hold.Digest ||
		!bytes.Equal(first.Hold.Preimage, second.Hold.Preimage) ||
		!first.AckDeadline.Equal(second.AckDeadline) {
		t.Fatal("same locked facts produced different Hold creation authority")
	}
}

func TestV28ExactPaidHoldCreationSourceHasNoCallerLifecycleFields(t *testing.T) {
	typeOfFields := reflect.TypeOf(ExactPaidHoldCreationFieldsV1{})
	for _, forbidden := range []string{
		"State", "AckDeadline", "InvoiceVersion", "WebhookEventID", "WebhookDeliveryID",
		"EventID", "DeliveryID", "AcknowledgedAt", "ManualReviewAt",
		"AcknowledgedByAPIKeyID", "ProcessingResult", "MerchantOrderStatus",
		"IdempotencyKeyHash", "RequestFingerprint", "Version", "CreatedAt", "UpdatedAt", "Digest",
	} {
		if _, exists := typeOfFields.FieldByName(forbidden); exists {
			t.Fatalf("caller-owned exact-paid Hold lifecycle field escaped: %s", forbidden)
		}
	}
}

func exactPaidHoldCreationFixtureV1() ExactPaidHoldCreationFieldsV1 {
	return ExactPaidHoldCreationFieldsV1{
		HoldID:             mustUUID("018f1234-5678-7abc-8def-0123456789c1"),
		AckID:              "fack_" + strings.Repeat("c", 64),
		InvoiceID:          mustUUID("018f1234-5678-7abc-8def-0123456789c2"),
		MerchantID:         mustUUID("018f1234-5678-7abc-8def-0123456789c3"),
		StoreID:            mustUUID("018f1234-5678-7abc-8def-0123456789c4"),
		PaidInvoiceVersion: 10,
		OwnerTime:          time.Date(2026, 8, 21, 11, 12, 13, 456789000, time.UTC),
	}
}
