package schema56projection

import (
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestV28ExactPaidInvoicePairGolden(t *testing.T) {
	before, paid := validExactPaidInvoicePairV1()
	encoded, err := EncodeV28ExactPaidInvoicePairV1(before, paid)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(encoded.Before.Preimage), 651; got != want {
		t.Fatalf("before preimage length = %d; want %d", got, want)
	}
	if got, want := hex.EncodeToString(encoded.Before.Digest[:]), "60352de5174450ba6c8945191313b07b092136740ae77f13f0d8f481a5c600e8"; got != want {
		t.Fatalf("before digest = %s; want %s", got, want)
	}
	if got, want := len(encoded.Paid.Preimage), 675; got != want {
		t.Fatalf("paid preimage length = %d; want %d", got, want)
	}
	if got, want := hex.EncodeToString(encoded.Paid.Digest[:]), "716489efd44be46740fd7610b6ef5389d7a9f92a14e178abab6389dbe84b392a"; got != want {
		t.Fatalf("paid digest = %s; want %s", got, want)
	}
}

func TestV28ExactPaidInvoicePairRejectsDrift(t *testing.T) {
	validBefore, validPaid := validExactPaidInvoicePairV1()
	tests := []struct {
		name   string
		change func(*ExactPaidInvoiceAuthoritySnapshotV1, *ExactPaidInvoiceAuthoritySnapshotV1)
	}{
		{"wrong version jump", func(_ *ExactPaidInvoiceAuthoritySnapshotV1, paid *ExactPaidInvoiceAuthoritySnapshotV1) {
			paid.InvoiceVersion++
		}},
		{"two owner times", func(_ *ExactPaidInvoiceAuthoritySnapshotV1, paid *ExactPaidInvoiceAuthoritySnapshotV1) {
			paid.DetectedAt.Value = paid.DetectedAt.Value.Add(time.Microsecond)
		}},
		{"identity drift", func(_ *ExactPaidInvoiceAuthoritySnapshotV1, paid *ExactPaidInvoiceAuthoritySnapshotV1) {
			paid.WalletID = mustUUID("018f1234-5678-7abc-8def-0123456789fe")
		}},
		{"address drift", func(_ *ExactPaidInvoiceAuthoritySnapshotV1, paid *ExactPaidInvoiceAuthoritySnapshotV1) {
			paid.PaymentAddressCanonical[0] = 0x42
		}},
		{"inexact paid amount", func(_ *ExactPaidInvoiceAuthoritySnapshotV1, paid *ExactPaidInvoiceAuthoritySnapshotV1) {
			paid.ConfirmedAmountAtomic = "999999"
		}},
		{"before already detected", func(before *ExactPaidInvoiceAuthoritySnapshotV1, _ *ExactPaidInvoiceAuthoritySnapshotV1) {
			before.DetectedAt = OptionalTimestamp{Value: before.UpdatedAt, Valid: true}
		}},
		{"review flag", func(_ *ExactPaidInvoiceAuthoritySnapshotV1, paid *ExactPaidInvoiceAuthoritySnapshotV1) {
			paid.ReviewRequired = true
		}},
		{"noncanonical decimal", func(before *ExactPaidInvoiceAuthoritySnapshotV1, _ *ExactPaidInvoiceAuthoritySnapshotV1) {
			before.ExpectedPaymentAmount = "1.0"
		}},
		{"wrong contract", func(before *ExactPaidInvoiceAuthoritySnapshotV1, _ *ExactPaidInvoiceAuthoritySnapshotV1) {
			before.TokenContract = "other"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			before, paid := cloneExactPaidInvoicePairV1(validBefore, validPaid)
			test.change(&before, &paid)
			if _, err := EncodeV28ExactPaidInvoicePairV1(before, paid); !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func TestV28ExactPaidInvoicePairAcceptsExpiredPredecessor(t *testing.T) {
	before, paid := validExactPaidInvoicePairV1()
	before.Status = "EXPIRED"
	before.ExpiredAt = OptionalTimestamp{Value: before.ExpiresAt, Valid: true}
	paid.ExpiredAt = before.ExpiredAt
	if _, err := EncodeV28ExactPaidInvoicePairV1(before, paid); err != nil {
		t.Fatal(err)
	}
}

func validExactPaidInvoicePairV1() (ExactPaidInvoiceAuthoritySnapshotV1, ExactPaidInvoiceAuthoritySnapshotV1) {
	created := time.UnixMicro(1_700_000_000_000_000).UTC()
	ownerTime := created.Add(30 * time.Minute)
	address, ok := decodePublicTRONAddress(publicTransactionTokenContract)
	if !ok {
		panic("test TRON address invalid")
	}
	before := ExactPaidInvoiceAuthoritySnapshotV1{
		ID:                        mustUUID("018f1234-5678-7abc-8def-0123456789c1"),
		InvoiceNo:                 "inv_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		PaymentIntentID:           mustUUID("018f1234-5678-7abc-8def-0123456789c2"),
		AttemptNo:                 1,
		MerchantID:                mustUUID("018f1234-5678-7abc-8def-0123456789c3"),
		StoreID:                   mustUUID("018f1234-5678-7abc-8def-0123456789c4"),
		WalletID:                  mustUUID("018f1234-5678-7abc-8def-0123456789c5"),
		ChainAssetID:              mustUUID("018f1234-5678-7abc-8def-0123456789c6"),
		Network:                   "TRON",
		Asset:                     "USDT",
		TokenContract:             publicTransactionTokenContract,
		AssetDecimals:             6,
		BasePaymentAmount:         "1.000000000000000000",
		ExpectedPaymentAmount:     "1.000000000000000000",
		ReceivedPaymentAmount:     exactPaidZeroDecimal18,
		ConfirmedPaymentAmount:    exactPaidZeroDecimal18,
		BaseAmountAtomic:          "1000000",
		ExpectedAmountAtomic:      "1000000",
		ReceivedAmountAtomic:      "0",
		ConfirmedAmountAtomic:     "0",
		PaymentAddress:            publicTransactionTokenContract,
		PaymentAddressCanonical:   append([]byte(nil), address[:]...),
		ExchangeRateQuoteID:       mustUUID("018f1234-5678-7abc-8def-0123456789c7"),
		ExchangeRate:              "1.000000000000000000",
		RateSource:                "TEST_AUTHORITY",
		QuoteValidUntilAtCreation: created.Add(time.Hour),
		Status:                    "PENDING",
		FundingOutcome:            "NONE",
		InvoiceVersion:            7,
		CreatedAt:                 created,
		ExpiresAt:                 created.Add(time.Hour),
		MatchingUntil:             created.Add(2 * time.Hour),
		ReuseAfter:                created.Add(3 * time.Hour),
		UpdatedAt:                 created,
	}
	paid := before
	paid.PaymentAddressCanonical = append([]byte(nil), before.PaymentAddressCanonical...)
	paid.ReceivedPaymentAmount = paid.ExpectedPaymentAmount
	paid.ConfirmedPaymentAmount = paid.ExpectedPaymentAmount
	paid.ReceivedAmountAtomic = paid.ExpectedAmountAtomic
	paid.ConfirmedAmountAtomic = paid.ExpectedAmountAtomic
	paid.Status = "PAID"
	paid.FundingOutcome = "EXACT"
	paid.InvoiceVersion = before.InvoiceVersion + 3
	paid.DetectedAt = OptionalTimestamp{Value: ownerTime, Valid: true}
	paid.PaidAt = OptionalTimestamp{Value: ownerTime, Valid: true}
	paid.UpdatedAt = ownerTime
	return before, paid
}

func cloneExactPaidInvoicePairV1(
	before ExactPaidInvoiceAuthoritySnapshotV1,
	paid ExactPaidInvoiceAuthoritySnapshotV1,
) (ExactPaidInvoiceAuthoritySnapshotV1, ExactPaidInvoiceAuthoritySnapshotV1) {
	before.PaymentAddressCanonical = append([]byte(nil), before.PaymentAddressCanonical...)
	paid.PaymentAddressCanonical = append([]byte(nil), paid.PaymentAddressCanonical...)
	return before, paid
}
