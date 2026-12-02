package schema56projection

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestLegacyV28PaidPayloadGoldens(t *testing.T) {
	common := validLegacyV28PaidCommon()
	original, err := EncodeLegacyV28PaidOriginalV1(LegacyV28PaidOriginalV1{Common: common})
	if err != nil {
		t.Fatal(err)
	}
	assertEncodingGolden(t, original, 369, "3257329f5840efe2f07497ffd96533f1a6e59c24d79a43a803cefd2d3645f586")

	funding, err := EncodeLegacyV28PaidFundingFactV1(LegacyV28PaidFundingFactV1{Common: common})
	if err != nil {
		t.Fatal(err)
	}
	assertEncodingGolden(t, funding, 382, "8d7dc3f697286569f003f5c6d344d6c22eaec065c986f226c3fac18a50f72fc2")
	if original.Digest == funding.Digest {
		t.Fatal("pre-M35 and M35 funding-fact payloads collapsed to one digest")
	}
}

func TestLegacyV28PayloadsDriveSealedLogicalOutbox(t *testing.T) {
	identity := validLogicalOutbox()
	common := validLegacyV28PaidCommon()
	identity.AggregateVersion = common.InvoiceVersion
	identity.Payload = LegacyV28PaidFundingFactV1{Common: common}
	encoded, err := EncodeLogicalOutbox(identity)
	if err != nil {
		t.Fatal(err)
	}
	identity.Payload = LegacyV28PaidOriginalV1{Common: common}
	original, err := EncodeLogicalOutbox(identity)
	if err != nil {
		t.Fatal(err)
	}
	if encoded.Digest == original.Digest {
		t.Fatal("logical Outbox failed to bind the exact legacy payload branch")
	}
}

func TestLegacyV28PaidRejectsMalformedFacts(t *testing.T) {
	base := validLegacyV28PaidCommon()
	tests := []struct {
		name   string
		change func(*LegacyV28PaidCommon)
	}{
		{"invalid payment id", func(value *LegacyV28PaidCommon) { value.PaymentID = "pi_public" }},
		{"invalid invoice id", func(value *LegacyV28PaidCommon) { value.InvoiceNo = "inv_public" }},
		{"empty order", func(value *LegacyV28PaidCommon) { value.OrderID = "" }},
		{"embedded NUL", func(value *LegacyV28PaidCommon) { value.OrderID = "order\x00id" }},
		{"zero invoice version", func(value *LegacyV28PaidCommon) { value.InvoiceVersion = 0 }},
		{"lowercase network", func(value *LegacyV28PaidCommon) { value.Network = "tron" }},
		{"amount mismatch", func(value *LegacyV28PaidCommon) { value.ReceivedAmountAtomic = "130000701" }},
		{"leading zero amount", func(value *LegacyV28PaidCommon) {
			value.ExpectedAmountAtomic, value.ReceivedAmountAtomic = "013", "013"
		}},
		{"uppercase txid", func(value *LegacyV28PaidCommon) { value.TxID = strings.Repeat("A", 64) }},
		{"negative event", func(value *LegacyV28PaidCommon) { value.EventIndex = -1 }},
		{"negative block", func(value *LegacyV28PaidCommon) { value.BlockNumber = -1 }},
		{"submicro block time", func(value *LegacyV28PaidCommon) { value.BlockTimestamp = value.BlockTimestamp.Add(time.Nanosecond) }},
		{"missing paid time", func(value *LegacyV28PaidCommon) { value.PaidAt = time.Time{} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := base
			test.change(&candidate)
			if _, err := EncodeLegacyV28PaidFundingFactV1(LegacyV28PaidFundingFactV1{Common: candidate}); !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func TestLegacyV28OriginalUsesTheSharedStrictValidator(t *testing.T) {
	value := validLegacyV28PaidCommon()
	value.ExpectedAmountAtomic = "0"
	value.ReceivedAmountAtomic = "0"
	if _, err := EncodeLegacyV28PaidOriginalV1(LegacyV28PaidOriginalV1{Common: value}); !errors.Is(err, ErrInvalidProjection) {
		t.Fatalf("error = %v; want ErrInvalidProjection", err)
	}
}

func TestLegacyV29ManualReviewGolden(t *testing.T) {
	value := validLegacyV29ManualReview()
	encoded, err := EncodeLegacyV29ManualReviewV1(value)
	if err != nil {
		t.Fatal(err)
	}
	assertEncodingGolden(t, encoded, 605, "f755bf7983f594b1eb3d8f18512a72d60c0d2815083ae3695a3f2f6fa3ba80e2")

	identity := validLogicalOutbox()
	identity.Payload = value
	if _, err := EncodeLogicalOutbox(identity); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyV29ManualReviewPublishedBranchGolden(t *testing.T) {
	value := validLegacyV29ManualReview()
	value.PriorPaidOutboxState = "PUBLISHED"
	value.PaidOutboxSupersededAt = OptionalTimestamp{}
	value.PaidOutboxMayHaveEscaped = true
	encoded, err := EncodeLegacyV29ManualReviewV1(value)
	if err != nil {
		t.Fatal(err)
	}
	assertEncodingGolden(t, encoded, 605, "f42393b9ab7c7320e7b77368e453f7380a589cee8e3c5a91ef5a660b22f44e0c")
}

func TestLegacyV29ManualReviewRejectsOuterVersionMismatch(t *testing.T) {
	identity := validLogicalOutbox()
	payload := validLegacyV29ManualReview()
	identity.AggregateVersion = payload.InvoiceVersion + 1
	identity.Payload = payload
	if _, err := EncodeLogicalOutbox(identity); !errors.Is(err, ErrInvalidProjection) {
		t.Fatalf("error = %v; want ErrInvalidProjection", err)
	}
}

func TestLegacyV29ManualReviewAcceptsReviewedVariants(t *testing.T) {
	tests := []struct {
		name   string
		change func(*LegacyV29ManualReviewV1)
	}{
		{"late finality", func(value *LegacyV29ManualReviewV1) {
			value.FindingType = "LATE_FINALITY_CONTRADICTION"
			value.ReasonCode = "V29_LATE_FINALITY_CONTRADICTION"
		}},
		{"canonical reorg", func(value *LegacyV29ManualReviewV1) {
			value.FindingType = "CANONICAL_REORG_CONFLICT"
			value.ReasonCode = "V29_CANONICAL_REORG_CONFLICT"
		}},
		{"pending escaped", func(value *LegacyV29ManualReviewV1) { value.PaidOutboxMayHaveEscaped = true }},
		{"failed escaped", func(value *LegacyV29ManualReviewV1) {
			value.PriorPaidOutboxState = "FAILED"
			value.PaidOutboxMayHaveEscaped = true
		}},
		{"processing escaped", func(value *LegacyV29ManualReviewV1) {
			value.PriorPaidOutboxState = "PROCESSING"
			value.PaidOutboxMayHaveEscaped = true
		}},
		{"dead escaped", func(value *LegacyV29ManualReviewV1) {
			value.PriorPaidOutboxState = "DEAD"
			value.PaidOutboxMayHaveEscaped = true
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := validLegacyV29ManualReview()
			test.change(&value)
			if _, err := EncodeLegacyV29ManualReviewV1(value); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLegacyV29ManualReviewRejectsMalformedTopology(t *testing.T) {
	base := validLegacyV29ManualReview()
	tests := []struct {
		name   string
		change func(*LegacyV29ManualReviewV1)
	}{
		{"version one", func(value *LegacyV29ManualReviewV1) { value.InvoiceVersion = 1 }},
		{"expected received mismatch", func(value *LegacyV29ManualReviewV1) { value.ReceivedAmountAtomic = "999" }},
		{"wrong reason", func(value *LegacyV29ManualReviewV1) { value.ReasonCode = "V29_CANONICAL_REORG_CONFLICT" }},
		{"amount mismatch", func(value *LegacyV29ManualReviewV1) { value.ConfirmedAmountAtomic = "999" }},
		{"missing paid time", func(value *LegacyV29ManualReviewV1) { value.PaidAt = time.Time{} }},
		{"zero prior version", func(value *LegacyV29ManualReviewV1) { value.PriorPaidOutboxAggregateVersion = 0 }},
		{"zero prior outbox", func(value *LegacyV29ManualReviewV1) { value.PriorPaidOutboxID = UUID{} }},
		{"bad finding id", func(value *LegacyV29ManualReviewV1) { value.FindingNo = "pfr_public" }},
		{"bad case id", func(value *LegacyV29ManualReviewV1) { value.ManualReviewCaseNo = "case_public" }},
		{"unknown outbox state", func(value *LegacyV29ManualReviewV1) { value.PriorPaidOutboxState = "RETRYING" }},
		{"published with superseded time", func(value *LegacyV29ManualReviewV1) {
			value.PriorPaidOutboxState = "PUBLISHED"
			value.PaidOutboxMayHaveEscaped = true
		}},
		{"published claimed contained", func(value *LegacyV29ManualReviewV1) {
			value.PriorPaidOutboxState = "PUBLISHED"
			value.PaidOutboxSupersededAt = OptionalTimestamp{}
		}},
		{"failed claimed pristine", func(value *LegacyV29ManualReviewV1) {
			value.PriorPaidOutboxState = "FAILED"
			value.PaidOutboxMayHaveEscaped = false
		}},
		{"pending missing superseded time", func(value *LegacyV29ManualReviewV1) {
			value.PaidOutboxSupersededAt = OptionalTimestamp{}
		}},
		{"hidden superseded time", func(value *LegacyV29ManualReviewV1) {
			value.PaidOutboxSupersededAt.Valid = false
		}},
		{"zero evidence digest", func(value *LegacyV29ManualReviewV1) { value.EvidenceSHA256 = Digest{} }},
		{"submicro paid time", func(value *LegacyV29ManualReviewV1) { value.PaidAt = value.PaidAt.Add(time.Nanosecond) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := base
			test.change(&candidate)
			if _, err := EncodeLegacyV29ManualReviewV1(candidate); !errors.Is(err, ErrInvalidProjection) {
				t.Fatalf("error = %v; want ErrInvalidProjection", err)
			}
		})
	}
}

func validLegacyV28PaidCommon() LegacyV28PaidCommon {
	return LegacyV28PaidCommon{
		PaymentID:            "pi_01K00000000000000000000000",
		InvoiceNo:            "inv_01K00000000000000000000000",
		OrderID:              "ORDER-20260804-0001",
		InvoiceVersion:       4,
		Network:              "TRON",
		Asset:                "USDT",
		TokenContract:        "TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj",
		Address:              "TJRabPrwbZy45sbavfcjinPJC18kjpRTv8",
		ExpectedAmountAtomic: "130000700",
		ReceivedAmountAtomic: "130000700",
		TxID:                 strings.Repeat("11", 32),
		EventIndex:           3,
		BlockNumber:          123456789,
		BlockTimestamp:       time.UnixMicro(1_700_000_000_123_456).UTC(),
		PaidAt:               time.UnixMicro(1_700_000_060_123_456).UTC(),
	}
}

func validLegacyV29ManualReview() LegacyV29ManualReviewV1 {
	return LegacyV29ManualReviewV1{
		PaymentID:                       "pi_01K00000000000000000000000",
		InvoiceNo:                       "inv_01K00000000000000000000000",
		OrderID:                         "W2C-20260804-0001",
		InvoiceVersion:                  7,
		Network:                         "TRON",
		Asset:                           "USDT",
		TokenContract:                   "TXLAQ63Xg1NAzckPwKHvzw7CSEmLMEqcdj",
		Address:                         "TJRabPrwbZy45sbavfcjinPJC18kjpRTv8",
		ExpectedAmountAtomic:            "100000000",
		ReceivedAmountAtomic:            "100000000",
		ConfirmedAmountAtomic:           "100000000",
		PaidAt:                          time.UnixMicro(1_785_823_628_123_456).UTC(),
		FindingNo:                       "pfr_018f123456787abc8def0123456789ac",
		FindingType:                     "ADDITIONAL_EXACT_TRANSFER",
		ReasonCode:                      "V29_ADDITIONAL_EXACT_TRANSFER",
		PriorPaidOutboxID:               mustUUID("018f1234-5678-7abc-8def-0123456789ad"),
		PriorPaidOutboxAggregateVersion: 6,
		PriorPaidOutboxState:            "PENDING",
		PaidOutboxSupersededAt: OptionalTimestamp{
			Value: time.UnixMicro(1_785_823_680_654_321).UTC(),
			Valid: true,
		},
		PaidOutboxMayHaveEscaped: false,
		EvidenceSHA256:           digestSequence(0),
		ManualReviewCaseNo:       "case_018f123456787abc8def0123456789ae",
	}
}
