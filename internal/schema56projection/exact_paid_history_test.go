package schema56projection

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestV28ExactPaidHistorySetGolden(t *testing.T) {
	encoded, err := EncodeV28ExactPaidHistorySetV1(exactPaidHistoryFixtureV1())
	if err != nil {
		t.Fatal(err)
	}
	assertExactPaidHistoryGolden(t, "detected", encoded.Detected, 415, "5cc44264881470b6058e0fed7e21895e8e3f041bdfaed5b3441a205d5d68db0a")
	assertExactPaidHistoryGolden(t, "confirming", encoded.Confirming, 422, "bf168ba692c5e67825401f526cac8d24c0eba7383f4be6560547e27acbcf0450")
	assertExactPaidHistoryGolden(t, "paid", encoded.Paid, 406, "881373716ccb5e8d51fc8ee19044911f5ecf7864ea470d45e57c5e69d7e3c5b4")
}

func TestV28ExactPaidHistorySetRejectsSourceDrift(t *testing.T) {
	valid := exactPaidHistoryFixtureV1()
	tests := []struct {
		name   string
		change func(*ExactPaidHistorySetFieldsV1)
	}{
		{"wrong predecessor", func(value *ExactPaidHistorySetFieldsV1) { value.PredecessorStatus = "DETECTED" }},
		{"version overflow", func(value *ExactPaidHistorySetFieldsV1) {
			value.PreviousInvoiceVersion = exactPaidInvoiceMaximumVersion - 2
		}},
		{"duplicate history id", func(value *ExactPaidHistorySetFieldsV1) { value.PaidHistoryID = value.ConfirmingHistoryID }},
		{"cross-domain uuid splice", func(value *ExactPaidHistorySetFieldsV1) { value.AllocationID = value.InvoiceID }},
		{"future block", func(value *ExactPaidHistorySetFieldsV1) { value.BlockTimestamp = value.OwnerTime.Add(time.Microsecond) }},
		{"first seen before block", func(value *ExactPaidHistorySetFieldsV1) {
			value.TransactionFirstSeenAt = value.BlockTimestamp.Add(-time.Microsecond)
		}},
		{"first seen after owner", func(value *ExactPaidHistorySetFieldsV1) {
			value.TransactionFirstSeenAt = value.OwnerTime.Add(time.Microsecond)
		}},
		{"uppercase txid", func(value *ExactPaidHistorySetFieldsV1) { value.TxID = strings.Repeat("A", 64) }},
		{"zero amount", func(value *ExactPaidHistorySetFieldsV1) { value.AmountAtomic = "0" }},
		{"submicrosecond owner", func(value *ExactPaidHistorySetFieldsV1) { value.OwnerTime = value.OwnerTime.Add(time.Nanosecond) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := valid
			test.change(&value)
			if _, err := EncodeV28ExactPaidHistorySetV1(value); !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func TestV28ExactPaidHistorySetDerivesDelayedDetection(t *testing.T) {
	normalFields := exactPaidHistoryFixtureV1()
	normal, err := EncodeV28ExactPaidHistorySetV1(normalFields)
	if err != nil {
		t.Fatal(err)
	}

	lateFields := normalFields
	lateFields.TransactionFirstSeenAt = lateFields.InvoiceExpiresAt.Add(time.Microsecond)
	lateFields.OwnerTime = lateFields.TransactionFirstSeenAt.Add(time.Minute)
	late, err := EncodeV28ExactPaidHistorySetV1(lateFields)
	if err != nil {
		t.Fatal(err)
	}
	if late.Detected.Digest == normal.Detected.Digest {
		t.Fatal("late first_seen_at did not change derived History authority")
	}

	expiredFields := normalFields
	expiredFields.PredecessorStatus = "EXPIRED"
	expired, err := EncodeV28ExactPaidHistorySetV1(expiredFields)
	if err != nil {
		t.Fatal(err)
	}
	if expired.Detected.Digest == normal.Detected.Digest {
		t.Fatal("EXPIRED predecessor did not change derived History authority")
	}
}

func TestV28ExactPaidHistorySetDeterministic(t *testing.T) {
	fields := exactPaidHistoryFixtureV1()
	first, err := EncodeV28ExactPaidHistorySetV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	second, err := EncodeV28ExactPaidHistorySetV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	if first.Detected.Digest != second.Detected.Digest ||
		first.Confirming.Digest != second.Confirming.Digest ||
		first.Paid.Digest != second.Paid.Digest ||
		!bytes.Equal(first.Detected.Preimage, second.Detected.Preimage) ||
		!bytes.Equal(first.Confirming.Preimage, second.Confirming.Preimage) ||
		!bytes.Equal(first.Paid.Preimage, second.Paid.Preimage) {
		t.Fatal("same locked facts produced different History authority")
	}
}

func exactPaidHistoryFixtureV1() ExactPaidHistorySetFieldsV1 {
	ownerTime := time.Date(2026, 8, 21, 9, 10, 11, 123456000, time.UTC)
	return ExactPaidHistorySetFieldsV1{
		DetectedHistoryID:       mustUUID("018f1234-5678-7abc-8def-0123456789a1"),
		ConfirmingHistoryID:     mustUUID("018f1234-5678-7abc-8def-0123456789a2"),
		PaidHistoryID:           mustUUID("018f1234-5678-7abc-8def-0123456789a3"),
		InvoiceID:               mustUUID("018f1234-5678-7abc-8def-0123456789a4"),
		PredecessorStatus:       "PENDING",
		PreviousInvoiceVersion:  7,
		AllocationID:            mustUUID("018f1234-5678-7abc-8def-0123456789a5"),
		BlockchainTransactionID: mustUUID("018f1234-5678-7abc-8def-0123456789a6"),
		FinalityDecisionID:      mustUUID("018f1234-5678-7abc-8def-0123456789a7"),
		DiscoveryBatchID:        mustUUID("018f1234-5678-7abc-8def-0123456789a8"),
		WalletComplianceCheckID: mustUUID("018f1234-5678-7abc-8def-0123456789a9"),
		AmountAtomic:            "1250000",
		TxID:                    strings.Repeat("8", 64),
		EventIndex:              0,
		BlockNumber:             65_432_100,
		BlockTimestamp:          ownerTime.Add(-time.Minute),
		TransactionFirstSeenAt:  ownerTime.Add(-30 * time.Second),
		InvoiceExpiresAt:        ownerTime.Add(time.Hour),
		OwnerTime:               ownerTime,
	}
}

func assertExactPaidHistoryGolden(t *testing.T, name string, value RowEncoding, length int, digest string) {
	t.Helper()
	if len(value.Preimage) != length {
		t.Fatalf("%s preimage length = %d; want %d", name, len(value.Preimage), length)
	}
	if got := hex.EncodeToString(value.Digest[:]); got != digest {
		t.Fatalf("%s SHA-256 = %s; want %s", name, got, digest)
	}
}
