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

func TestV28ExactPaidOutboxSetGoldens(t *testing.T) {
	fields := exactPaidOutboxFixtureV1()
	encoded, err := EncodeV28ExactPaidOutboxSetV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	assertExactPaidOutboxGolden(t, "detected-payload", encoded.DetectedPayload, 361, "a6ad11cfed0678addeefa19e3814a1870c39c2cef6b1e90843743e46fdb11b2b")
	assertExactPaidOutboxGolden(t, "confirming-payload", encoded.ConfirmingPayload, 365, "67028fb652d547cb8bd04b7ea4ddaedd33d727bdd26121011dd18476f9518e82")
	assertExactPaidOutboxGolden(t, "paid-payload", encoded.PaidPayload, 378, "5bf1b06f42be0c87ad20c886eaaede393c93c667619efcd5285909660db28231")
	assertExactPaidOutboxGolden(t, "detected-row", encoded.Detected, 229, "c6430aed714a7d43443389a5b1dfbfc1b33ef6bae11a65e52e77bd15496903c2")
	assertExactPaidOutboxGolden(t, "confirming-row", encoded.Confirming, 233, "89c913ca27f1148ce91128e941c9789c07865e171a840b66e6aa12620330914a")
	assertExactPaidOutboxGolden(t, "paid-row", encoded.Paid, 221, "c34cb02e78330128d15218e1b3977d0cb59d2acc845a4ef1734d7c20877aee3f")
}

func TestV28ExactPaidOutboxPaidPayloadReusesFreezeF(t *testing.T) {
	fields := exactPaidOutboxFixtureV1()
	encoded, err := EncodeV28ExactPaidOutboxSetV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := EncodeLegacyV28PaidFundingFactV1(LegacyV28PaidFundingFactV1{
		Common: exactPaidOutboxLegacyPaidCommonV1(fields, exactPaidOutboxStageV1{
			InvoiceVersion: fields.PreviousInvoiceVersion + 3,
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if encoded.PaidPayload.Digest != expected.Digest || !bytes.Equal(encoded.PaidPayload.Preimage, expected.Preimage) {
		t.Fatal("PAID payload forked the frozen funding-fact codec")
	}
}

func TestV28ExactPaidOutboxSetRejectsSourceDrift(t *testing.T) {
	valid := exactPaidOutboxFixtureV1()
	tests := []struct {
		name   string
		change func(*ExactPaidOutboxSetFieldsV1)
	}{
		{"duplicate outbox id", func(value *ExactPaidOutboxSetFieldsV1) { value.PaidOutboxID = value.DetectedOutboxID }},
		{"duplicate event id", func(value *ExactPaidOutboxSetFieldsV1) { value.PaidEventID = value.DetectedEventID }},
		{"noncanonical event id", func(value *ExactPaidOutboxSetFieldsV1) { value.DetectedEventID = "evt_public" }},
		{"version overflow", func(value *ExactPaidOutboxSetFieldsV1) {
			value.PreviousInvoiceVersion = exactPaidInvoiceMaximumVersion - 2
		}},
		{"wrong network", func(value *ExactPaidOutboxSetFieldsV1) { value.Network = "ETH" }},
		{"wrong asset", func(value *ExactPaidOutboxSetFieldsV1) { value.Asset = "USDC" }},
		{"wrong token", func(value *ExactPaidOutboxSetFieldsV1) { value.TokenContract = "TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj" }},
		{"zero amount", func(value *ExactPaidOutboxSetFieldsV1) { value.ExpectedAmountAtomic = "0" }},
		{"uppercase txid", func(value *ExactPaidOutboxSetFieldsV1) { value.TxID = strings.Repeat("A", 64) }},
		{"future block", func(value *ExactPaidOutboxSetFieldsV1) { value.BlockTimestamp = value.OwnerTime.Add(time.Microsecond) }},
		{"split owner clock", func(value *ExactPaidOutboxSetFieldsV1) { value.OwnerTime = value.OwnerTime.Add(time.Nanosecond) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := valid
			test.change(&value)
			if _, err := EncodeV28ExactPaidOutboxSetV1(value); !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func TestV28ExactPaidOutboxSetDeterministic(t *testing.T) {
	fields := exactPaidOutboxFixtureV1()
	first, err := EncodeV28ExactPaidOutboxSetV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	second, err := EncodeV28ExactPaidOutboxSetV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	firstRows := [...]RowEncoding{first.DetectedPayload, first.ConfirmingPayload, first.PaidPayload, first.Detected, first.Confirming, first.Paid}
	secondRows := [...]RowEncoding{second.DetectedPayload, second.ConfirmingPayload, second.PaidPayload, second.Detected, second.Confirming, second.Paid}
	for index := range firstRows {
		if firstRows[index].Digest != secondRows[index].Digest || !bytes.Equal(firstRows[index].Preimage, secondRows[index].Preimage) {
			t.Fatalf("encoding %d is not deterministic", index)
		}
	}
}

func TestV28ExactPaidOutboxSourceHasNoCallerSemanticOrMutableDispatchFields(t *testing.T) {
	typeOfFields := reflect.TypeOf(ExactPaidOutboxSetFieldsV1{})
	for _, forbidden := range []string{
		"EventType", "Status", "FundingOutcome", "PaidAt", "Payload", "PayloadDigest",
		"State", "AttemptCount", "AvailableAt", "LockedBy", "LockedUntil",
		"LastErrorCode", "PublishedAt", "CreatedAt",
	} {
		if _, exists := typeOfFields.FieldByName(forbidden); exists {
			t.Fatalf("caller-owned exact-paid Outbox field escaped: %s", forbidden)
		}
	}
}

func exactPaidOutboxFixtureV1() ExactPaidOutboxSetFieldsV1 {
	ownerTime := time.Date(2026, 8, 21, 10, 11, 12, 345678000, time.UTC)
	return ExactPaidOutboxSetFieldsV1{
		DetectedOutboxID:       mustUUID("018f1234-5678-7abc-8def-0123456789b1"),
		ConfirmingOutboxID:     mustUUID("018f1234-5678-7abc-8def-0123456789b2"),
		PaidOutboxID:           mustUUID("018f1234-5678-7abc-8def-0123456789b3"),
		DetectedEventID:        "evt_018f123456787abc8def0123456789b4",
		ConfirmingEventID:      "evt_018f123456787abc8def0123456789b5",
		PaidEventID:            "evt_018f123456787abc8def0123456789b6",
		InvoiceID:              mustUUID("018f1234-5678-7abc-8def-0123456789b7"),
		PaymentID:              "pi_01ARZ3NDEKTSV4RRFFQ69G5FAA",
		InvoiceNo:              "inv_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		OrderID:                "ORDER-20260821-0001",
		PreviousInvoiceVersion: 7,
		Network:                "TRON",
		Asset:                  "USDT",
		TokenContract:          publicTransactionTokenContract,
		Address:                publicTransactionTokenContract,
		ExpectedAmountAtomic:   "1000000",
		TxID:                   strings.Repeat("9", 64),
		EventIndex:             0,
		BlockNumber:            65_432_101,
		BlockTimestamp:         ownerTime.Add(-time.Minute),
		OwnerTime:              ownerTime,
	}
}

func assertExactPaidOutboxGolden(t *testing.T, name string, value RowEncoding, length int, digest string) {
	t.Helper()
	if len(value.Preimage) != length {
		t.Fatalf("%s preimage length = %d SHA-256=%s; want %d", name, len(value.Preimage), hex.EncodeToString(value.Digest[:]), length)
	}
	if got := hex.EncodeToString(value.Digest[:]); got != digest {
		t.Fatalf("%s SHA-256 = %s; want %s", name, got, digest)
	}
}
