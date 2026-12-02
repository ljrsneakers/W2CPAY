package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

func TestExactPaidReceiptCanonicalRoundTripV1(t *testing.T) {
	fields := exactPaidReceiptFixtureV1()
	receipt, err := NewExactPaidReceiptV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := receipt.CanonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalExactPaidReceiptV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	parsedFields, err := parsed.FieldsV1()
	if err != nil || parsedFields != fields {
		t.Fatalf("fields=%+v err=%v", parsedFields, err)
	}
	digest, err := receipt.SHA256V1()
	if err != nil {
		t.Fatal(err)
	}
	parsedDigest, err := parsed.SHA256V1()
	if err != nil || parsedDigest != digest {
		t.Fatalf("parsed digest=%s want=%s err=%v", parsedDigest, digest, err)
	}
	if len(raw) != 3230 || digest != "ce3f93aca7fff1dcec420542d4a451db754351130f856d2dfc781768176e882e" {
		t.Fatalf("receipt golden len=%d sha256=%s raw=%s", len(raw), digest, raw)
	}
}

func TestExactPaidReceiptRejectsEveryBindingDriftV1(t *testing.T) {
	base := exactPaidReceiptFixtureV1()
	tests := []struct {
		name   string
		mutate func(*ExactPaidReceiptFieldsV1)
	}{
		{"schema", func(v *ExactPaidReceiptFieldsV1) { v.Schema = "wrong" }},
		{"root", func(v *ExactPaidReceiptFieldsV1) { v.BusinessRootID = "UPPER" }},
		{"effect", func(v *ExactPaidReceiptFieldsV1) { v.EffectID = strings.Repeat("0", 64) }},
		{"intent", func(v *ExactPaidReceiptFieldsV1) { v.IntentID = "x" }},
		{"durable intent", func(v *ExactPaidReceiptFieldsV1) { v.DurableIntentSHA256 = "a" }},
		{"mutation request", func(v *ExactPaidReceiptFieldsV1) { v.MutationRequestSHA256 = "b" }},
		{"effect payload", func(v *ExactPaidReceiptFieldsV1) { v.ProtectedEffectPayloadSHA256 = "b" }},
		{"record", func(v *ExactPaidReceiptFieldsV1) { v.RecordSHA256 = "c" }},
		{"outcome", func(v *ExactPaidReceiptFieldsV1) { v.StoredConsumptionOutcomeSHA256 = "d" }},
		{"fence", func(v *ExactPaidReceiptFieldsV1) { v.ConsumedFenceSHA256 = "e" }},
		{"operation", func(v *ExactPaidReceiptFieldsV1) { v.OperationKind = "advance-finality-journal" }},
		{"invoice", func(v *ExactPaidReceiptFieldsV1) { v.InvoiceID = "not-a-uuid" }},
		{"invoice number", func(v *ExactPaidReceiptFieldsV1) { v.InvoiceNo = "inv_lower" }},
		{"invoice before", func(v *ExactPaidReceiptFieldsV1) { v.InvoiceBeforeSHA256 = "a" }},
		{"invoice paid", func(v *ExactPaidReceiptFieldsV1) { v.InvoicePaidSHA256 = v.InvoiceBeforeSHA256 }},
		{"zero previous version", func(v *ExactPaidReceiptFieldsV1) { v.PreviousInvoiceVersion = 0 }},
		{"detected version", func(v *ExactPaidReceiptFieldsV1) { v.DetectedInvoiceVersion++ }},
		{"confirming version", func(v *ExactPaidReceiptFieldsV1) { v.ConfirmingInvoiceVersion++ }},
		{"paid version", func(v *ExactPaidReceiptFieldsV1) { v.PaidInvoiceVersion++ }},
		{"allocation", func(v *ExactPaidReceiptFieldsV1) { v.AllocationID = v.InvoiceID }},
		{"allocation digest", func(v *ExactPaidReceiptFieldsV1) { v.AllocationSHA256 = "a" }},
		{"transaction", func(v *ExactPaidReceiptFieldsV1) { v.BlockchainTransactionID = v.AllocationID }},
		{"match evidence", func(v *ExactPaidReceiptFieldsV1) { v.MatchEvidenceSHA256 = "f" }},
		{"history duplicate", func(v *ExactPaidReceiptFieldsV1) { v.PaidHistoryID = v.DetectedHistoryID }},
		{"history digest", func(v *ExactPaidReceiptFieldsV1) { v.ConfirmingHistorySHA256 = "a" }},
		{"outbox duplicate", func(v *ExactPaidReceiptFieldsV1) { v.PaidOutboxID = v.DetectedOutboxID }},
		{"event duplicate", func(v *ExactPaidReceiptFieldsV1) { v.PaidOutboxEventID = v.DetectedOutboxEventID }},
		{"outbox digest", func(v *ExactPaidReceiptFieldsV1) { v.PaidOutboxSHA256 = "a" }},
		{"paid payload", func(v *ExactPaidReceiptFieldsV1) { v.PaidPayloadSHA256 = "1" }},
		{"hold", func(v *ExactPaidReceiptFieldsV1) { v.FulfillmentHoldID = "bad" }},
		{"ack", func(v *ExactPaidReceiptFieldsV1) { v.FulfillmentAckID = "fack_bad" }},
		{"hold digest", func(v *ExactPaidReceiptFieldsV1) { v.FulfillmentHoldSHA256 = "a" }},
		{"hold deadline", func(v *ExactPaidReceiptFieldsV1) { v.FulfillmentHoldDeadline = v.PaidAt }},
		{"consumer outbox", func(v *ExactPaidReceiptFieldsV1) { v.ProtectedConsumerOutboxID = "BAD" }},
		{"consumer payload", func(v *ExactPaidReceiptFieldsV1) { v.ProtectedConsumerOutboxPayloadSHA256 = "a" }},
		{"paid time", func(v *ExactPaidReceiptFieldsV1) { v.PaidAt = "2026-08-21T12:34:56Z" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fields := base
			test.mutate(&fields)
			if _, err := NewExactPaidReceiptV1(fields); err == nil {
				t.Fatal("drifted receipt accepted")
			}
		})
	}
}

func TestExactPaidReceiptBindsCanonicalHoldCreationV1(t *testing.T) {
	fields := exactPaidReceiptFixtureV1()
	ownerTime, err := time.Parse(exactPaidReceiptTimeLayoutV1, fields.PaidAt)
	if err != nil {
		t.Fatal(err)
	}
	hold, err := schema56projection.EncodeV28ExactPaidHoldCreationV1(
		schema56projection.ExactPaidHoldCreationFieldsV1{
			HoldID:             mustExactPaidProjectionUUIDV1(t, fields.FulfillmentHoldID),
			AckID:              fields.FulfillmentAckID,
			InvoiceID:          mustExactPaidProjectionUUIDV1(t, fields.InvoiceID),
			MerchantID:         mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000001201"),
			StoreID:            mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000001301"),
			PaidInvoiceVersion: int64(fields.PaidInvoiceVersion),
			OwnerTime:          ownerTime,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	fields.FulfillmentHoldSHA256 = hex.EncodeToString(hold.Hold.Digest[:])
	fields.FulfillmentHoldDeadline = hold.AckDeadline.UTC().Format(exactPaidReceiptTimeLayoutV1)
	if _, err = NewExactPaidReceiptV1(fields); err != nil {
		t.Fatalf("canonical Hold creation constituent rejected: %v", err)
	}
}

func TestExactPaidReceiptParserRejectsNoncanonicalAndTamperedValuesV1(t *testing.T) {
	receipt, err := NewExactPaidReceiptV1(exactPaidReceiptFixtureV1())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := receipt.CanonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range [][]byte{
		nil,
		append(append([]byte(nil), raw...), '\n'),
		bytes.Replace(raw, []byte(`"paid_at":`), []byte(`"unknown":1,"paid_at":`), 1),
		bytes.Replace(raw, []byte(`"schema":`), []byte(` "schema":`), 1),
		bytes.Repeat([]byte("x"), maximumExactPaidReceiptV1+1),
	} {
		if _, err = ParseCanonicalExactPaidReceiptV1(candidate); err == nil {
			t.Fatalf("noncanonical receipt accepted: %q", candidate)
		}
	}
	if _, err = (ExactPaidReceiptV1{}).FieldsV1(); err == nil {
		t.Fatal("zero receipt exposed fields")
	}
	if _, err = (ExactPaidReceiptV1{}).CanonicalCopyV1(); err == nil {
		t.Fatal("zero receipt exposed bytes")
	}
	if _, err = (ExactPaidReceiptV1{}).SHA256V1(); err == nil {
		t.Fatal("zero receipt exposed digest")
	}
}

func exactPaidReceiptFixtureV1() ExactPaidReceiptFieldsV1 {
	return ExactPaidReceiptFieldsV1{
		Schema: ExactPaidReceiptSchemaV1, BusinessRootID: "root.finality.primary",
		EffectID: strings.Repeat("a", 64), IntentID: "intent.v28.exact-paid",
		DurableIntentSHA256: strings.Repeat("b", 64), MutationRequestSHA256: strings.Repeat("c", 64),
		ProtectedEffectPayloadSHA256: strings.Repeat("4", 64),
		RecordSHA256:                 strings.Repeat("d", 64), StoredConsumptionOutcomeSHA256: strings.Repeat("e", 64),
		ConsumedFenceSHA256: strings.Repeat("f", 64), OperationKind: ExactPaidOperationKindV1,
		InvoiceID: "28000000-0000-7000-8000-000000000601", InvoiceNo: "inv_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		InvoiceBeforeSHA256: strings.Repeat("5", 64), InvoicePaidSHA256: strings.Repeat("6", 64),
		PreviousInvoiceVersion: 7, DetectedInvoiceVersion: 8, ConfirmingInvoiceVersion: 9, PaidInvoiceVersion: 10,
		AllocationID: "28000000-0000-7000-8000-000000000701", AllocationSHA256: strings.Repeat("7", 64),
		BlockchainTransactionID: "28000000-0000-7000-8000-000000000801",
		MatchEvidenceSHA256:     strings.Repeat("1", 64),
		DetectedHistoryID:       "28000000-0000-7000-8000-000000000901", DetectedHistorySHA256: strings.Repeat("8", 64),
		ConfirmingHistoryID: "28000000-0000-7000-8000-000000000902", ConfirmingHistorySHA256: strings.Repeat("9", 64),
		PaidHistoryID: "28000000-0000-7000-8000-000000000903", PaidHistorySHA256: strings.Repeat("a", 64),
		DetectedOutboxID: "28000000-0000-7000-8000-000000001001", DetectedOutboxEventID: "evt_28000000000070008000000000001001",
		DetectedOutboxSHA256: strings.Repeat("b", 64),
		ConfirmingOutboxID:   "28000000-0000-7000-8000-000000001002", ConfirmingOutboxEventID: "evt_28000000000070008000000000001002",
		ConfirmingOutboxSHA256: strings.Repeat("c", 64),
		PaidOutboxID:           "28000000-0000-7000-8000-000000001003", PaidOutboxEventID: "evt_28000000000070008000000000001003",
		PaidOutboxSHA256:  strings.Repeat("d", 64),
		PaidPayloadSHA256: strings.Repeat("2", 64), FulfillmentHoldID: "28000000-0000-7000-8000-000000001101",
		FulfillmentAckID: "fack_" + strings.Repeat("3", 64), FulfillmentHoldSHA256: strings.Repeat("e", 64),
		FulfillmentHoldDeadline: "2026-08-22T12:34:56.123456Z", ProtectedConsumerOutboxID: "outbox.v28.exact-paid",
		ProtectedConsumerOutboxPayloadSHA256: strings.Repeat("f", 64),
		PaidAt:                               "2026-08-21T12:34:56.123456Z",
	}
}

func mustExactPaidProjectionUUIDV1(t *testing.T, value string) schema56projection.UUID {
	t.Helper()
	raw, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || len(raw) != 16 {
		t.Fatalf("invalid projection UUID fixture %q: %v", value, err)
	}
	var id schema56projection.UUID
	copy(id[:], raw)
	if !id.Valid() {
		t.Fatalf("projection UUID fixture is invalid: %q", value)
	}
	return id
}
