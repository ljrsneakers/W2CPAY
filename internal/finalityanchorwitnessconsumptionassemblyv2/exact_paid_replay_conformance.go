package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

var errExactPaidReplayConformanceV1 = errors.New("finality authority exact-paid replay conformance invariant")

// exactPaidReplayAcknowledgementV1 is the immutable half of the receipt/ACK
// cross-reference. It deliberately contains no delivery lease, attempt, error
// or publication state.
type exactPaidReplayAcknowledgementV1 struct {
	OutboxID       string
	EffectID       string
	ReceiptSHA256  string
	AcknowledgedAt time.Time
}

// exactPaidReplayObservationV1 models an exact-cardinality result from a
// future reviewed source. Slices preserve missing/duplicate evidence without
// selecting a PostgreSQL row or NULL ABI. InvoiceBefore is intentionally
// absent: only its immutable digest survives in the permanent receipt.
type exactPaidReplayObservationV1 struct {
	Receipts        []ExactPaidReceiptV1
	PaidInvoices    []schema56projection.ExactPaidInvoiceAuthoritySnapshotV1
	Allocations     []schema56projection.Allocation
	HistorySets     []schema56projection.ExactPaidHistorySetFieldsV1
	OutboxSets      []schema56projection.ExactPaidOutboxSetFieldsV1
	HoldCreations   []schema56projection.ExactPaidHoldCreationFieldsV1
	Acknowledgments []exactPaidReplayAcknowledgementV1
}

// exactPaidReplayResultV1 is a zero-write terminal comparator. It has no
// transaction, callback or mutation surface.
type exactPaidReplayResultV1 struct {
	receiptRaw     []byte
	receiptSHA256  string
	commitRequired bool
	writeOrder     []string
}

// exactPaidReplayValidatedMaterialV1 is the private hand-off from the single
// permanent-replay validator to narrower semantic conformance checks. It
// prevents a replay trace from reimplementing or weakening receipt, ACK or
// sealed-authority validation.
type exactPaidReplayValidatedMaterialV1 struct {
	result  exactPaidReplayResultV1
	fields  exactPaidGenerationPlanFieldsV1
	receipt ExactPaidReceiptFieldsV1
}

func (value exactPaidReplayResultV1) snapshotV1() ([]byte, string, bool, []string, error) {
	receipt, err := ParseCanonicalExactPaidReceiptV1(value.receiptRaw)
	if err != nil || value.commitRequired || len(value.writeOrder) != 0 {
		return nil, "", false, nil, errExactPaidReplayConformanceV1
	}
	digest, err := receipt.SHA256V1()
	if err != nil || subtle.ConstantTimeCompare([]byte(digest), []byte(value.receiptSHA256)) != 1 {
		return nil, "", false, nil, errExactPaidReplayConformanceV1
	}
	return append([]byte(nil), value.receiptRaw...), digest, false, nil, nil
}

// validateV28ExactPaidReplayV1 proves that one permanent receipt still binds
// one complete current PAID generation and one immutable consumer-outbox ACK.
// It returns the original receipt bytes with commit_required=false and never
// derives a second receipt, ACK or write plan.
func validateV28ExactPaidReplayV1(
	anchor exactPaidSealedAuthorityAnchorV1,
	observed exactPaidReplayObservationV1,
) (exactPaidReplayResultV1, error) {
	validated, err := validateV28ExactPaidReplayMaterialV1(anchor, observed)
	if err != nil {
		return exactPaidReplayResultV1{}, err
	}
	return validated.result, nil
}

func validateV28ExactPaidReplayMaterialV1(
	anchor exactPaidSealedAuthorityAnchorV1,
	observed exactPaidReplayObservationV1,
) (exactPaidReplayValidatedMaterialV1, error) {
	if len(observed.Receipts) != 1 || len(observed.PaidInvoices) != 1 ||
		len(observed.Allocations) != 1 || len(observed.HistorySets) != 1 ||
		len(observed.OutboxSets) != 1 || len(observed.HoldCreations) != 1 ||
		len(observed.Acknowledgments) != 1 {
		return exactPaidReplayValidatedMaterialV1{}, errExactPaidReplayConformanceV1
	}
	receipt := observed.Receipts[0]
	receiptFields, receiptRaw, receiptSHA, receiptErr := receipt.snapshotV1()
	if receiptErr != nil || receiptFields.PreviousInvoiceVersion > uint64(^uint64(0)>>1) {
		return exactPaidReplayValidatedMaterialV1{}, errExactPaidReplayConformanceV1
	}

	paid := observed.PaidInvoices[0]
	history := observed.HistorySets[0]
	before := exactPaidReplayPredecessorComparatorV1(receiptFields, paid, history)
	business := exactPaidGenerationBusinessFieldsV1{
		InvoiceBefore: before,
		InvoicePaid:   paid,
		Allocation:    observed.Allocations[0],
		History:       history,
		Outbox:        observed.OutboxSets[0],
		Hold:          observed.HoldCreations[0],
	}
	mapped, err := mapV28ExactPaidSealedEffectInvoiceV1(business, anchor)
	if err != nil {
		return exactPaidReplayValidatedMaterialV1{}, errExactPaidReplayConformanceV1
	}
	plan, err := buildV28ExactPaidGenerationPlanV1(mapped)
	if err != nil {
		return exactPaidReplayValidatedMaterialV1{}, errExactPaidReplayConformanceV1
	}

	expected := exactPaidGenerationReceiptFieldsV1(
		mapped, plan.InvoicePair, plan.Allocation, plan.History, plan.Outbox, plan.Hold,
	)
	// No current InvoiceBefore row exists after PAID. Its original digest is a
	// permanent receipt commitment and is never reconstructed from the PAID row.
	expected.InvoiceBeforeSHA256 = receiptFields.InvoiceBeforeSHA256
	if expected != receiptFields {
		return exactPaidReplayValidatedMaterialV1{}, errExactPaidReplayConformanceV1
	}

	ack := observed.Acknowledgments[0]
	paidAt, paidAtErr := time.Parse(exactPaidReceiptTimeLayoutV1, receiptFields.PaidAt)
	if paidAtErr != nil || ack.OutboxID != receiptFields.ProtectedConsumerOutboxID ||
		ack.EffectID != receiptFields.EffectID ||
		subtle.ConstantTimeCompare([]byte(ack.ReceiptSHA256), []byte(receiptSHA)) != 1 ||
		!ack.AcknowledgedAt.Equal(paidAt) ||
		ack.AcknowledgedAt.UTC().Format(exactPaidReceiptTimeLayoutV1) != receiptFields.PaidAt {
		return exactPaidReplayValidatedMaterialV1{}, errExactPaidReplayConformanceV1
	}

	result := exactPaidReplayResultV1{
		receiptRaw:    append([]byte(nil), receiptRaw...),
		receiptSHA256: receiptSHA,
	}
	if replayRaw, replaySHA, commitRequired, writeOrder, snapshotErr := result.snapshotV1(); snapshotErr != nil || commitRequired || len(writeOrder) != 0 ||
		!bytes.Equal(replayRaw, receiptRaw) || replaySHA != receiptSHA {
		return exactPaidReplayValidatedMaterialV1{}, errExactPaidReplayConformanceV1
	}
	return exactPaidReplayValidatedMaterialV1{result: result, fields: mapped, receipt: receiptFields}, nil
}

// exactPaidReplayPredecessorComparatorV1 exists only to reuse the paired
// Invoice codec's PAID validation. Its Before digest is deliberately discarded
// and replaced by the permanent receipt commitment above.
func exactPaidReplayPredecessorComparatorV1(
	receipt ExactPaidReceiptFieldsV1,
	paid schema56projection.ExactPaidInvoiceAuthoritySnapshotV1,
	history schema56projection.ExactPaidHistorySetFieldsV1,
) schema56projection.ExactPaidInvoiceAuthoritySnapshotV1 {
	before := paid
	before.PaymentAddressCanonical = append([]byte(nil), paid.PaymentAddressCanonical...)
	before.Status = history.PredecessorStatus
	before.FundingOutcome = "NONE"
	before.ReviewRequired = false
	before.ReceivedPaymentAmount = "0.000000000000000000"
	before.ConfirmedPaymentAmount = "0.000000000000000000"
	before.ReceivedAmountAtomic = "0"
	before.ConfirmedAmountAtomic = "0"
	before.InvoiceVersion = int64(receipt.PreviousInvoiceVersion)
	before.DetectedAt = schema56projection.OptionalTimestamp{}
	before.PaidAt = schema56projection.OptionalTimestamp{}
	before.UpdatedAt = before.CreatedAt
	return before
}
