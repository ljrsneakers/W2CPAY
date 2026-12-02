package finalityanchorwitnessconsumptionassemblyv2

import (
	"encoding/hex"
	"errors"

	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

var errExactPaidGenerationPlanV1 = errors.New("finality authority exact-paid generation plan invariant")

type exactPaidGenerationAuthorityV1 struct {
	BusinessRootID                       string
	EffectID                             string
	IntentID                             string
	PaymentIntentID                      schema56projection.UUID
	ReservationID                        schema56projection.UUID
	PaymentID                            string
	OrderID                              string
	DurableIntentSHA256                  string
	MutationRequestSHA256                string
	ProtectedEffectPayloadSHA256         string
	RecordSHA256                         string
	StoredConsumptionOutcomeSHA256       string
	ConsumedFenceSHA256                  string
	ProtectedConsumerOutboxID            string
	ProtectedConsumerOutboxPayloadSHA256 string
}

type exactPaidGenerationPlanFieldsV1 struct {
	Authority     exactPaidGenerationAuthorityV1
	InvoiceBefore schema56projection.ExactPaidInvoiceAuthoritySnapshotV1
	InvoicePaid   schema56projection.ExactPaidInvoiceAuthoritySnapshotV1
	Allocation    schema56projection.Allocation
	History       schema56projection.ExactPaidHistorySetFieldsV1
	Outbox        schema56projection.ExactPaidOutboxSetFieldsV1
	Hold          schema56projection.ExactPaidHoldCreationFieldsV1
}

type exactPaidGenerationPlanV1 struct {
	InvoicePair schema56projection.ExactPaidInvoicePairEncodingV1
	Allocation  schema56projection.RowEncoding
	History     schema56projection.ExactPaidHistorySetEncodingV1
	Outbox      schema56projection.ExactPaidOutboxSetEncodingV1
	Hold        schema56projection.ExactPaidHoldCreationEncodingV1
	Receipt     ExactPaidReceiptV1
	WriteOrder  [8]string
}

var exactPaidGenerationWriteOrderV1 = [8]string{
	"allocation-and-transaction-state",
	"invoice-detected-history-outbox",
	"invoice-confirming-history-outbox",
	"invoice-paid-history-outbox",
	"fulfillment-hold",
	"workflow-receipt",
	"protected-consumer-outbox-ack",
	"force-deferred-constraints",
}

// buildV28ExactPaidGenerationPlanV1 is a pure candidate transaction planner.
// It owns no SQL, lock, transaction or runtime capability. Its only purpose is
// to prove that the separately frozen constituent codecs and receipt can be
// composed from one mutually consistent locked fact set. A future SQL source
// remains a separate, unassigned review unit.
func buildV28ExactPaidGenerationPlanV1(fields exactPaidGenerationPlanFieldsV1) (exactPaidGenerationPlanV1, error) {
	if !sameExactPaidGenerationFactsV1(fields) {
		return exactPaidGenerationPlanV1{}, errExactPaidGenerationPlanV1
	}

	invoicePair, err := schema56projection.EncodeV28ExactPaidInvoicePairV1(fields.InvoiceBefore, fields.InvoicePaid)
	if err != nil {
		return exactPaidGenerationPlanV1{}, errExactPaidGenerationPlanV1
	}
	allocation, err := schema56projection.EncodeLegacyV28ExactPaidAllocationV1(fields.Allocation)
	if err != nil {
		return exactPaidGenerationPlanV1{}, errExactPaidGenerationPlanV1
	}
	history, err := schema56projection.EncodeV28ExactPaidHistorySetV1(fields.History)
	if err != nil {
		return exactPaidGenerationPlanV1{}, errExactPaidGenerationPlanV1
	}
	outbox, err := schema56projection.EncodeV28ExactPaidOutboxSetV1(fields.Outbox)
	if err != nil {
		return exactPaidGenerationPlanV1{}, errExactPaidGenerationPlanV1
	}
	hold, err := schema56projection.EncodeV28ExactPaidHoldCreationV1(fields.Hold)
	if err != nil {
		return exactPaidGenerationPlanV1{}, errExactPaidGenerationPlanV1
	}

	receipt, err := NewExactPaidReceiptV1(exactPaidGenerationReceiptFieldsV1(
		fields, invoicePair, allocation, history, outbox, hold,
	))
	if err != nil {
		return exactPaidGenerationPlanV1{}, errExactPaidGenerationPlanV1
	}
	return exactPaidGenerationPlanV1{
		InvoicePair: invoicePair,
		Allocation:  allocation,
		History:     history,
		Outbox:      outbox,
		Hold:        hold,
		Receipt:     receipt,
		WriteOrder:  exactPaidGenerationWriteOrderV1,
	}, nil
}

func sameExactPaidGenerationFactsV1(fields exactPaidGenerationPlanFieldsV1) bool {
	before := fields.InvoiceBefore
	paid := fields.InvoicePaid
	allocation := fields.Allocation
	history := fields.History
	outbox := fields.Outbox
	hold := fields.Hold
	ownerTime := hold.OwnerTime
	return before.ID == paid.ID && before.ID == allocation.InvoiceID &&
		before.ID == history.InvoiceID && before.ID == outbox.InvoiceID && before.ID == hold.InvoiceID &&
		before.InvoiceNo == outbox.InvoiceNo &&
		before.PaymentIntentID == fields.Authority.PaymentIntentID &&
		allocation.ReservationID == fields.Authority.ReservationID &&
		outbox.PaymentID == fields.Authority.PaymentID && outbox.OrderID == fields.Authority.OrderID &&
		before.MerchantID == paid.MerchantID && before.MerchantID == hold.MerchantID &&
		before.StoreID == paid.StoreID && before.StoreID == hold.StoreID &&
		before.InvoiceVersion == history.PreviousInvoiceVersion &&
		before.InvoiceVersion == outbox.PreviousInvoiceVersion &&
		paid.InvoiceVersion == hold.PaidInvoiceVersion && paid.InvoiceVersion == before.InvoiceVersion+3 &&
		before.Status == history.PredecessorStatus && before.ExpiresAt.Equal(history.InvoiceExpiresAt) &&
		before.Network == outbox.Network && before.Asset == outbox.Asset &&
		before.TokenContract == outbox.TokenContract && before.PaymentAddress == outbox.Address &&
		before.ExpectedAmountAtomic == allocation.AllocatedAmountAtomic &&
		before.ExpectedAmountAtomic == allocation.TransactionAmountAtomic &&
		before.ExpectedAmountAtomic == history.AmountAtomic &&
		before.ExpectedAmountAtomic == outbox.ExpectedAmountAtomic &&
		allocation.ID == history.AllocationID &&
		allocation.BlockchainTransactionID == history.BlockchainTransactionID &&
		allocation.FinalityDecisionID == history.FinalityDecisionID &&
		allocation.DiscoveryBatchID.Valid && allocation.DiscoveryBatchID.Value == history.DiscoveryBatchID &&
		allocation.WalletComplianceCheckID == history.WalletComplianceCheckID &&
		allocation.TxID == history.TxID && allocation.TxID == outbox.TxID &&
		allocation.EventIndex == history.EventIndex && allocation.EventIndex == outbox.EventIndex &&
		history.BlockNumber == outbox.BlockNumber && history.BlockTimestamp.Equal(outbox.BlockTimestamp) &&
		paid.PaidAt.Valid && paid.PaidAt.Value.Equal(ownerTime) && paid.UpdatedAt.Equal(ownerTime) &&
		allocation.CreatedAt.Equal(ownerTime) && allocation.ConfirmedAt.Equal(ownerTime) &&
		history.OwnerTime.Equal(ownerTime) && outbox.OwnerTime.Equal(ownerTime) &&
		exactPaidGenerationUUIDsUniqueV1(fields)
}

func exactPaidGenerationUUIDsUniqueV1(fields exactPaidGenerationPlanFieldsV1) bool {
	identities := [...]schema56projection.UUID{
		fields.InvoiceBefore.ID,
		fields.Allocation.ID,
		fields.Allocation.BlockchainTransactionID,
		fields.History.DetectedHistoryID,
		fields.History.ConfirmingHistoryID,
		fields.History.PaidHistoryID,
		fields.Outbox.DetectedOutboxID,
		fields.Outbox.ConfirmingOutboxID,
		fields.Outbox.PaidOutboxID,
		fields.Hold.HoldID,
	}
	seen := make(map[schema56projection.UUID]struct{}, len(identities))
	for _, identity := range identities {
		if !identity.Valid() {
			return false
		}
		if _, exists := seen[identity]; exists {
			return false
		}
		seen[identity] = struct{}{}
	}
	return true
}

func exactPaidGenerationReceiptFieldsV1(
	fields exactPaidGenerationPlanFieldsV1,
	invoice schema56projection.ExactPaidInvoicePairEncodingV1,
	allocation schema56projection.RowEncoding,
	history schema56projection.ExactPaidHistorySetEncodingV1,
	outbox schema56projection.ExactPaidOutboxSetEncodingV1,
	hold schema56projection.ExactPaidHoldCreationEncodingV1,
) ExactPaidReceiptFieldsV1 {
	authority := fields.Authority
	return ExactPaidReceiptFieldsV1{
		Schema: ExactPaidReceiptSchemaV1, BusinessRootID: authority.BusinessRootID,
		EffectID: authority.EffectID, IntentID: authority.IntentID,
		DurableIntentSHA256:                  authority.DurableIntentSHA256,
		MutationRequestSHA256:                authority.MutationRequestSHA256,
		ProtectedEffectPayloadSHA256:         authority.ProtectedEffectPayloadSHA256,
		RecordSHA256:                         authority.RecordSHA256,
		StoredConsumptionOutcomeSHA256:       authority.StoredConsumptionOutcomeSHA256,
		ConsumedFenceSHA256:                  authority.ConsumedFenceSHA256,
		OperationKind:                        ExactPaidOperationKindV1,
		InvoiceID:                            exactPaidProjectionUUIDTextV1(fields.InvoiceBefore.ID),
		InvoiceNo:                            fields.InvoiceBefore.InvoiceNo,
		InvoiceBeforeSHA256:                  exactPaidProjectionDigestTextV1(invoice.Before.Digest),
		InvoicePaidSHA256:                    exactPaidProjectionDigestTextV1(invoice.Paid.Digest),
		PreviousInvoiceVersion:               uint64(fields.InvoiceBefore.InvoiceVersion),
		DetectedInvoiceVersion:               uint64(fields.InvoiceBefore.InvoiceVersion + 1),
		ConfirmingInvoiceVersion:             uint64(fields.InvoiceBefore.InvoiceVersion + 2),
		PaidInvoiceVersion:                   uint64(fields.InvoicePaid.InvoiceVersion),
		AllocationID:                         exactPaidProjectionUUIDTextV1(fields.Allocation.ID),
		AllocationSHA256:                     exactPaidProjectionDigestTextV1(allocation.Digest),
		BlockchainTransactionID:              exactPaidProjectionUUIDTextV1(fields.Allocation.BlockchainTransactionID),
		MatchEvidenceSHA256:                  exactPaidProjectionDigestTextV1(fields.Allocation.MatchEvidenceSHA256.Value),
		DetectedHistoryID:                    exactPaidProjectionUUIDTextV1(fields.History.DetectedHistoryID),
		DetectedHistorySHA256:                exactPaidProjectionDigestTextV1(history.Detected.Digest),
		ConfirmingHistoryID:                  exactPaidProjectionUUIDTextV1(fields.History.ConfirmingHistoryID),
		ConfirmingHistorySHA256:              exactPaidProjectionDigestTextV1(history.Confirming.Digest),
		PaidHistoryID:                        exactPaidProjectionUUIDTextV1(fields.History.PaidHistoryID),
		PaidHistorySHA256:                    exactPaidProjectionDigestTextV1(history.Paid.Digest),
		DetectedOutboxID:                     exactPaidProjectionUUIDTextV1(fields.Outbox.DetectedOutboxID),
		DetectedOutboxEventID:                fields.Outbox.DetectedEventID,
		DetectedOutboxSHA256:                 exactPaidProjectionDigestTextV1(outbox.Detected.Digest),
		ConfirmingOutboxID:                   exactPaidProjectionUUIDTextV1(fields.Outbox.ConfirmingOutboxID),
		ConfirmingOutboxEventID:              fields.Outbox.ConfirmingEventID,
		ConfirmingOutboxSHA256:               exactPaidProjectionDigestTextV1(outbox.Confirming.Digest),
		PaidOutboxID:                         exactPaidProjectionUUIDTextV1(fields.Outbox.PaidOutboxID),
		PaidOutboxEventID:                    fields.Outbox.PaidEventID,
		PaidOutboxSHA256:                     exactPaidProjectionDigestTextV1(outbox.Paid.Digest),
		PaidPayloadSHA256:                    exactPaidProjectionDigestTextV1(outbox.PaidPayload.Digest),
		FulfillmentHoldID:                    exactPaidProjectionUUIDTextV1(fields.Hold.HoldID),
		FulfillmentAckID:                     fields.Hold.AckID,
		FulfillmentHoldSHA256:                exactPaidProjectionDigestTextV1(hold.Hold.Digest),
		FulfillmentHoldDeadline:              hold.AckDeadline.UTC().Format(exactPaidReceiptTimeLayoutV1),
		ProtectedConsumerOutboxID:            authority.ProtectedConsumerOutboxID,
		ProtectedConsumerOutboxPayloadSHA256: authority.ProtectedConsumerOutboxPayloadSHA256,
		PaidAt:                               fields.Hold.OwnerTime.UTC().Format(exactPaidReceiptTimeLayoutV1),
	}
}

func exactPaidProjectionDigestTextV1(value schema56projection.Digest) string {
	return hex.EncodeToString(value[:])
}

func exactPaidProjectionUUIDTextV1(value schema56projection.UUID) string {
	raw := hex.EncodeToString(value[:])
	return raw[0:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:32]
}
