package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

func TestV28ExactPaidGenerationPlanComposesEveryConstituentV1(t *testing.T) {
	fields := exactPaidGenerationPlanFixtureV1(t)
	plan, err := buildV28ExactPaidGenerationPlanV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	receiptFields, err := plan.Receipt.FieldsV1()
	if err != nil {
		t.Fatal(err)
	}
	if receiptFields.InvoiceBeforeSHA256 != exactPaidProjectionDigestTextV1(plan.InvoicePair.Before.Digest) ||
		receiptFields.InvoicePaidSHA256 != exactPaidProjectionDigestTextV1(plan.InvoicePair.Paid.Digest) ||
		receiptFields.AllocationSHA256 != exactPaidProjectionDigestTextV1(plan.Allocation.Digest) ||
		receiptFields.DetectedHistorySHA256 != exactPaidProjectionDigestTextV1(plan.History.Detected.Digest) ||
		receiptFields.ConfirmingHistorySHA256 != exactPaidProjectionDigestTextV1(plan.History.Confirming.Digest) ||
		receiptFields.PaidHistorySHA256 != exactPaidProjectionDigestTextV1(plan.History.Paid.Digest) ||
		receiptFields.DetectedOutboxSHA256 != exactPaidProjectionDigestTextV1(plan.Outbox.Detected.Digest) ||
		receiptFields.ConfirmingOutboxSHA256 != exactPaidProjectionDigestTextV1(plan.Outbox.Confirming.Digest) ||
		receiptFields.PaidOutboxSHA256 != exactPaidProjectionDigestTextV1(plan.Outbox.Paid.Digest) ||
		receiptFields.PaidPayloadSHA256 != exactPaidProjectionDigestTextV1(plan.Outbox.PaidPayload.Digest) ||
		receiptFields.FulfillmentHoldSHA256 != exactPaidProjectionDigestTextV1(plan.Hold.Hold.Digest) {
		t.Fatal("receipt did not bind every code-owned constituent digest")
	}
	if plan.WriteOrder != exactPaidGenerationWriteOrderV1 {
		t.Fatalf("write order = %v; want %v", plan.WriteOrder, exactPaidGenerationWriteOrderV1)
	}
}

func TestV28ExactPaidGenerationPlanRejectsCrossTableSplicesV1(t *testing.T) {
	valid := exactPaidGenerationPlanFixtureV1(t)
	tests := []struct {
		name   string
		change func(*exactPaidGenerationPlanFieldsV1)
	}{
		{"invoice", func(value *exactPaidGenerationPlanFieldsV1) { value.Hold.InvoiceID = value.Hold.MerchantID }},
		{"payment intent", func(value *exactPaidGenerationPlanFieldsV1) {
			value.Authority.PaymentIntentID = value.Authority.ReservationID
		}},
		{"reservation", func(value *exactPaidGenerationPlanFieldsV1) {
			value.Allocation.ReservationID = value.InvoiceBefore.PaymentIntentID
		}},
		{"payment id", func(value *exactPaidGenerationPlanFieldsV1) { value.Outbox.PaymentID = "pi_01ARZ3NDEKTSV4RRFFQ69G5FAB" }},
		{"order id", func(value *exactPaidGenerationPlanFieldsV1) { value.Outbox.OrderID = "ORDER-SPLICED" }},
		{"merchant", func(value *exactPaidGenerationPlanFieldsV1) { value.Hold.MerchantID = value.Hold.StoreID }},
		{"invoice version", func(value *exactPaidGenerationPlanFieldsV1) { value.Outbox.PreviousInvoiceVersion++ }},
		{"paid version", func(value *exactPaidGenerationPlanFieldsV1) { value.Hold.PaidInvoiceVersion++ }},
		{"predecessor", func(value *exactPaidGenerationPlanFieldsV1) { value.History.PredecessorStatus = "EXPIRED" }},
		{"amount", func(value *exactPaidGenerationPlanFieldsV1) { value.History.AmountAtomic = "2000000" }},
		{"allocation", func(value *exactPaidGenerationPlanFieldsV1) {
			value.History.AllocationID = value.History.DiscoveryBatchID
		}},
		{"transaction", func(value *exactPaidGenerationPlanFieldsV1) {
			value.Allocation.BlockchainTransactionID = value.Allocation.ReservationID
		}},
		{"finality", func(value *exactPaidGenerationPlanFieldsV1) {
			value.History.FinalityDecisionID = value.History.WalletComplianceCheckID
		}},
		{"discovery", func(value *exactPaidGenerationPlanFieldsV1) {
			value.Allocation.DiscoveryBatchID.Value = value.Allocation.ReservationID
		}},
		{"txid", func(value *exactPaidGenerationPlanFieldsV1) { value.Outbox.TxID = strings.Repeat("7", 64) }},
		{"event index", func(value *exactPaidGenerationPlanFieldsV1) { value.Outbox.EventIndex++ }},
		{"block", func(value *exactPaidGenerationPlanFieldsV1) { value.Outbox.BlockNumber++ }},
		{"owner clock", func(value *exactPaidGenerationPlanFieldsV1) {
			value.Hold.OwnerTime = value.Hold.OwnerTime.Add(time.Microsecond)
		}},
		{"global identity", func(value *exactPaidGenerationPlanFieldsV1) { value.Hold.HoldID = value.Outbox.PaidOutboxID }},
		{"authority", func(value *exactPaidGenerationPlanFieldsV1) { value.Authority.RecordSHA256 = "bad" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := valid
			test.change(&value)
			if _, err := buildV28ExactPaidGenerationPlanV1(value); !errors.Is(err, errExactPaidGenerationPlanV1) {
				t.Fatalf("error = %v; want generation-plan invariant", err)
			}
		})
	}
}

func TestV28ExactPaidGenerationPlanDeterministicV1(t *testing.T) {
	fields := exactPaidGenerationPlanFixtureV1(t)
	first, err := buildV28ExactPaidGenerationPlanV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	second, err := buildV28ExactPaidGenerationPlanV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	firstRaw, err := first.Receipt.CanonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	secondRaw, err := second.Receipt.CanonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstRaw, secondRaw) || first.WriteOrder != second.WriteOrder {
		t.Fatal("same locked generation facts produced a different plan")
	}
}

func exactPaidGenerationPlanFixtureV1(t *testing.T) exactPaidGenerationPlanFieldsV1 {
	t.Helper()
	ownerTime := time.Date(2026, 8, 21, 12, 34, 56, 123456000, time.UTC)
	created := ownerTime.Add(-2 * time.Hour)
	addressBytes, err := hex.DecodeString("41a614f803b6fd780986a42c78ec9c7f77e6ded13c")
	if err != nil {
		t.Fatal(err)
	}
	before := schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{
		ID:              mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000601"),
		InvoiceNo:       "inv_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		PaymentIntentID: mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000602"),
		AttemptNo:       1,
		MerchantID:      mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000603"),
		StoreID:         mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000604"),
		WalletID:        mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000605"),
		ChainAssetID:    mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000606"),
		Network:         "TRON", Asset: "USDT", TokenContract: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", AssetDecimals: 6,
		BasePaymentAmount: "1.000000000000000000", ExpectedPaymentAmount: "1.000000000000000000",
		ReceivedPaymentAmount: "0.000000000000000000", ConfirmedPaymentAmount: "0.000000000000000000",
		BaseAmountAtomic: "1000000", ExpectedAmountAtomic: "1000000",
		ReceivedAmountAtomic: "0", ConfirmedAmountAtomic: "0",
		PaymentAddress: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", PaymentAddressCanonical: addressBytes,
		ExchangeRateQuoteID: mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000607"),
		ExchangeRate:        "1.000000000000000000", RateSource: "TEST_AUTHORITY",
		QuoteValidUntilAtCreation: created.Add(time.Hour), Status: "PENDING", FundingOutcome: "NONE",
		InvoiceVersion: 7, CreatedAt: created, ExpiresAt: created.Add(time.Hour),
		MatchingUntil: created.Add(3 * time.Hour), ReuseAfter: created.Add(4 * time.Hour), UpdatedAt: created,
	}
	paid := before
	paid.PaymentAddressCanonical = append([]byte(nil), before.PaymentAddressCanonical...)
	paid.ReceivedPaymentAmount = paid.ExpectedPaymentAmount
	paid.ConfirmedPaymentAmount = paid.ExpectedPaymentAmount
	paid.ReceivedAmountAtomic = paid.ExpectedAmountAtomic
	paid.ConfirmedAmountAtomic = paid.ExpectedAmountAtomic
	paid.Status = "PAID"
	paid.FundingOutcome = "EXACT"
	paid.InvoiceVersion = 10
	paid.DetectedAt = schema56projection.OptionalTimestamp{Value: ownerTime, Valid: true}
	paid.PaidAt = schema56projection.OptionalTimestamp{Value: ownerTime, Valid: true}
	paid.UpdatedAt = ownerTime

	allocationID := mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000701")
	transactionID := mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000801")
	discoveryID := mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000802")
	finalityID := mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000803")
	complianceID := mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000804")
	txID := strings.Repeat("8", 64)
	blockTime := ownerTime.Add(-time.Minute)
	allocation := schema56projection.Allocation{
		ID: allocationID, InvoiceID: before.ID, BlockchainTransactionID: transactionID,
		Network: "TRON", TxID: txID, EventIndex: 0,
		AllocatedAmountAtomic: "1000000", TransactionAmountAtomic: "1000000",
		MatchMethod: "EXACT_AMOUNT", Status: "CONFIRMED", MatchContractVersion: 1,
		ReservationID:      mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000805"),
		DiscoveryBatchID:   schema56projection.OptionalUUID{Value: discoveryID, Valid: true},
		FinalityDecisionID: finalityID, WalletComplianceCheckID: complianceID,
		MatchEvidenceSHA256: schema56projection.OptionalDigest{Value: exactPaidProjectionDigestFixtureV1(1), Valid: true},
		ConfirmedAt:         ownerTime, CreatedAt: ownerTime,
	}
	history := schema56projection.ExactPaidHistorySetFieldsV1{
		DetectedHistoryID:   mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000901"),
		ConfirmingHistoryID: mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000902"),
		PaidHistoryID:       mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000903"),
		InvoiceID:           before.ID, PredecessorStatus: before.Status, PreviousInvoiceVersion: before.InvoiceVersion,
		AllocationID: allocationID, BlockchainTransactionID: transactionID,
		FinalityDecisionID: finalityID, DiscoveryBatchID: discoveryID, WalletComplianceCheckID: complianceID,
		AmountAtomic: "1000000", TxID: txID, EventIndex: 0, BlockNumber: 65_432_100,
		BlockTimestamp: blockTime, TransactionFirstSeenAt: blockTime.Add(10 * time.Second),
		InvoiceExpiresAt: before.ExpiresAt, OwnerTime: ownerTime,
	}
	outbox := schema56projection.ExactPaidOutboxSetFieldsV1{
		DetectedOutboxID:   mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000001001"),
		ConfirmingOutboxID: mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000001002"),
		PaidOutboxID:       mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000001003"),
		DetectedEventID:    "evt_28000000000070008000000000001001",
		ConfirmingEventID:  "evt_28000000000070008000000000001002",
		PaidEventID:        "evt_28000000000070008000000000001003",
		InvoiceID:          before.ID, PaymentID: "pi_01ARZ3NDEKTSV4RRFFQ69G5FAA",
		InvoiceNo: before.InvoiceNo, OrderID: "ORDER-20260821-0001", PreviousInvoiceVersion: before.InvoiceVersion,
		Network: before.Network, Asset: before.Asset, TokenContract: before.TokenContract,
		Address: before.PaymentAddress, ExpectedAmountAtomic: before.ExpectedAmountAtomic,
		TxID: txID, EventIndex: 0, BlockNumber: history.BlockNumber,
		BlockTimestamp: blockTime, OwnerTime: ownerTime,
	}
	hold := schema56projection.ExactPaidHoldCreationFieldsV1{
		HoldID: mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000001101"),
		AckID:  "fack_" + strings.Repeat("3", 64), InvoiceID: before.ID,
		MerchantID: before.MerchantID, StoreID: before.StoreID,
		PaidInvoiceVersion: paid.InvoiceVersion, OwnerTime: ownerTime,
	}
	receiptFixture := exactPaidReceiptFixtureV1()
	return exactPaidGenerationPlanFieldsV1{
		Authority: exactPaidGenerationAuthorityV1{
			BusinessRootID: receiptFixture.BusinessRootID, EffectID: receiptFixture.EffectID,
			IntentID: receiptFixture.IntentID, DurableIntentSHA256: receiptFixture.DurableIntentSHA256,
			PaymentIntentID: before.PaymentIntentID, ReservationID: allocation.ReservationID,
			PaymentID: outbox.PaymentID, OrderID: outbox.OrderID,
			MutationRequestSHA256:                receiptFixture.MutationRequestSHA256,
			ProtectedEffectPayloadSHA256:         receiptFixture.ProtectedEffectPayloadSHA256,
			RecordSHA256:                         receiptFixture.RecordSHA256,
			StoredConsumptionOutcomeSHA256:       receiptFixture.StoredConsumptionOutcomeSHA256,
			ConsumedFenceSHA256:                  receiptFixture.ConsumedFenceSHA256,
			ProtectedConsumerOutboxID:            receiptFixture.ProtectedConsumerOutboxID,
			ProtectedConsumerOutboxPayloadSHA256: receiptFixture.ProtectedConsumerOutboxPayloadSHA256,
		},
		InvoiceBefore: before, InvoicePaid: paid, Allocation: allocation,
		History: history, Outbox: outbox, Hold: hold,
	}
}

func exactPaidProjectionDigestFixtureV1(seed byte) schema56projection.Digest {
	var digest schema56projection.Digest
	for index := range digest {
		digest[index] = seed + byte(index)
	}
	return digest
}
