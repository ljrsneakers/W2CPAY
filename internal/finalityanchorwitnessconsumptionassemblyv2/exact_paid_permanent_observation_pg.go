package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

var errExactPaidPermanentObservationPGV1 = errors.New("exact-paid permanent PostgreSQL observation invariant")

// The broad six-version window is deliberate. Before a fresh application it
// includes the three prospective generations; after an exact replay it
// includes the three permanent generations. The typed projector, not SQL,
// owns fresh/replay classification and exact cardinality.
const exactPaidPermanentHistoryObservationQueryV1 = `SELECT
  history_state.id,
  history_state.invoice_id,
  history_state.from_status,
  history_state.to_status,
  history_state.invoice_version,
  history_state.cause_type,
  history_state.cause_id,
  history_state.actor_type,
  history_state.actor_user_id,
  history_state.reason_code,
  history_state.reason,
  history_state.snapshot,
  history_state.created_at
FROM payments.invoice_status_history AS history_state
WHERE history_state.invoice_id = $1
  AND history_state.invoice_version BETWEEN pg_catalog.greatest(1::bigint, $2 - 2)
    AND CASE WHEN $2 > 9223372036854775804::bigint THEN 9223372036854775807::bigint ELSE $2 + 3 END
ORDER BY history_state.invoice_version, history_state.id
FOR UPDATE OF history_state`

const exactPaidPermanentOutboxObservationQueryV1 = `SELECT
  outbox_state.id,
  outbox_state.event_id,
  outbox_state.aggregate_type,
  outbox_state.aggregate_id,
  outbox_state.aggregate_version,
  outbox_state.event_type,
  outbox_state.payload,
  outbox_state.state,
  outbox_state.attempt_count,
  outbox_state.available_at,
  outbox_state.locked_by,
  outbox_state.locked_until,
  outbox_state.last_error_code,
  outbox_state.published_at,
  outbox_state.created_at
FROM infra.outbox_events AS outbox_state
WHERE outbox_state.aggregate_type = 'INVOICE'
  AND outbox_state.aggregate_id = $1
  AND outbox_state.aggregate_version BETWEEN pg_catalog.greatest(1::bigint, $2 - 2)
    AND CASE WHEN $2 > 9223372036854775804::bigint THEN 9223372036854775807::bigint ELSE $2 + 3 END
ORDER BY outbox_state.aggregate_version, outbox_state.event_type, outbox_state.id
FOR UPDATE OF outbox_state`

const exactPaidWorkflowReceiptObservationQueryV1 = `SELECT
  receipt_state.effect_id,
  receipt_state.receipt_raw,
  receipt_state.receipt_sha256,
  receipt_state.applied_at
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts AS receipt_state
WHERE receipt_state.effect_id = $1
ORDER BY receipt_state.effect_id
FOR KEY SHARE OF receipt_state`

const exactPaidConsumerAckObservationQueryV1 = `SELECT
  ack_state.outbox_id,
  ack_state.effect_id,
  ack_state.receipt_sha256,
  ack_state.acknowledged_at
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks AS ack_state
WHERE ack_state.effect_id = $1
ORDER BY ack_state.outbox_id
FOR KEY SHARE OF ack_state`

type exactPaidWorkflowReceiptRawV1 struct {
	effectID, receiptSHA256 string
	receiptRaw              []byte
	appliedAt               time.Time
}

type exactPaidConsumerAckRawV1 struct {
	outboxID, effectID, receiptSHA256 string
	acknowledgedAt                    time.Time
}

func scanExactPaidWorkflowReceiptRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidWorkflowReceiptRawV1, error) {
	var value exactPaidWorkflowReceiptRawV1
	err := row.Scan(&value.effectID, &value.receiptRaw, &value.receiptSHA256, &value.appliedAt)
	return value, err
}

func scanExactPaidConsumerAckRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidConsumerAckRawV1, error) {
	var value exactPaidConsumerAckRawV1
	err := row.Scan(&value.outboxID, &value.effectID, &value.receiptSHA256, &value.acknowledgedAt)
	return value, err
}

func queryExactPaidPermanentHistoryPGV1(
	ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, invoiceID pgtype.UUID, invoiceVersion int64,
) ([]exactPaidInvoiceStatusHistoryRawV1, error) {
	if !invoiceID.Valid || invoiceVersion < 1 {
		return nil, errExactPaidPermanentObservationPGV1
	}
	return queryExactPaidSetPGV1(ctx, tx, exactPaidPermanentHistoryObservationQueryV1,
		[]any{invoiceID, invoiceVersion}, scanExactPaidInvoiceStatusHistoryRawV1)
}

func queryExactPaidPermanentOutboxPGV1(
	ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, invoiceID pgtype.UUID, invoiceVersion int64,
) ([]exactPaidOutboxRawV1, error) {
	if !invoiceID.Valid || invoiceVersion < 1 {
		return nil, errExactPaidPermanentObservationPGV1
	}
	return queryExactPaidSetPGV1(ctx, tx, exactPaidPermanentOutboxObservationQueryV1,
		[]any{invoiceID, invoiceVersion}, scanExactPaidOutboxRawV1)
}

func queryExactPaidWorkflowReceiptsPGV1(
	ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, effectID string,
) ([]exactPaidWorkflowReceiptRawV1, error) {
	if !exactPaidDigestV1.MatchString(effectID) {
		return nil, errExactPaidPermanentObservationPGV1
	}
	return queryExactPaidSetPGV1(ctx, tx, exactPaidWorkflowReceiptObservationQueryV1,
		[]any{effectID}, scanExactPaidWorkflowReceiptRawV1)
}

func queryExactPaidConsumerAcksPGV1(
	ctx context.Context, tx exactPaidLockedFactsPGTransactionV1, effectID string,
) ([]exactPaidConsumerAckRawV1, error) {
	if !exactPaidDigestV1.MatchString(effectID) {
		return nil, errExactPaidPermanentObservationPGV1
	}
	return queryExactPaidSetPGV1(ctx, tx, exactPaidConsumerAckObservationQueryV1,
		[]any{effectID}, scanExactPaidConsumerAckRawV1)
}

// projectExactPaidPermanentReceiptAckPGV1 is the first immutable half of the
// seven-family replay projector. It revalidates bytes stored by the Workflow
// owner against the sealed Admission/Fence authority; no database digest or
// timestamp is accepted merely because it came from a typed scan destination.
func projectExactPaidPermanentReceiptAckPGV1(
	complete exactPaidCompleteLockedFactsPGV1,
) ([]ExactPaidReceiptV1, []exactPaidReplayAcknowledgementV1, error) {
	anchor, err := exactPaidSealedAuthorityAnchorFromCompleteV1(complete)
	if err != nil {
		return nil, nil, errExactPaidPermanentObservationPGV1
	}
	root, effectID, handleErr := anchor.Handle.FieldsV2()
	stored, storedErr := anchor.Stored.FieldsV2()
	if handleErr != nil || storedErr != nil || stored.EffectID != effectID {
		return nil, nil, errExactPaidPermanentObservationPGV1
	}

	receipts := make([]ExactPaidReceiptV1, len(complete.locked.workflowReceipts))
	for index, raw := range complete.locked.workflowReceipts {
		receipts[index], err = projectExactPaidWorkflowReceiptRawV1(raw, root, effectID, stored.IntentID)
		if err != nil {
			return nil, nil, err
		}
	}
	acks := make([]exactPaidReplayAcknowledgementV1, len(complete.locked.consumerAcks))
	for index, raw := range complete.locked.consumerAcks {
		acks[index], err = projectExactPaidConsumerAckRawV1(raw, effectID)
		if err != nil {
			return nil, nil, err
		}
	}
	return receipts, acks, nil
}

func projectExactPaidWorkflowReceiptRawV1(
	raw exactPaidWorkflowReceiptRawV1,
	expectedRoot, expectedEffect, expectedIntent string,
) (ExactPaidReceiptV1, error) {
	receipt, err := ParseCanonicalExactPaidReceiptV1(raw.receiptRaw)
	if err != nil {
		return ExactPaidReceiptV1{}, errExactPaidPermanentObservationPGV1
	}
	fields, _, digest, err := receipt.snapshotV1()
	paidAt, paidAtErr := time.Parse(exactPaidReceiptTimeLayoutV1, fields.PaidAt)
	if err != nil || paidAtErr != nil || raw.effectID != expectedEffect ||
		fields.BusinessRootID != expectedRoot || fields.EffectID != expectedEffect ||
		fields.IntentID != expectedIntent ||
		subtle.ConstantTimeCompare([]byte(raw.receiptSHA256), []byte(digest)) != 1 ||
		!raw.appliedAt.Equal(paidAt) ||
		raw.appliedAt.UTC().Format(exactPaidReceiptTimeLayoutV1) != fields.PaidAt {
		return ExactPaidReceiptV1{}, errExactPaidPermanentObservationPGV1
	}
	return receipt, nil
}

func projectExactPaidConsumerAckRawV1(
	raw exactPaidConsumerAckRawV1,
	expectedEffect string,
) (exactPaidReplayAcknowledgementV1, error) {
	if !exactPaidIdentifierV1.MatchString(raw.outboxID) || raw.effectID != expectedEffect ||
		!exactPaidDigestV1.MatchString(raw.receiptSHA256) || raw.acknowledgedAt.IsZero() ||
		raw.acknowledgedAt.Location() != time.UTC || raw.acknowledgedAt.Nanosecond()%1000 != 0 {
		return exactPaidReplayAcknowledgementV1{}, errExactPaidPermanentObservationPGV1
	}
	return exactPaidReplayAcknowledgementV1{
		OutboxID: raw.outboxID, EffectID: raw.effectID,
		ReceiptSHA256: raw.receiptSHA256, AcknowledgedAt: raw.acknowledgedAt,
	}, nil
}

func projectExactPaidAllocationRawV1(
	raw exactPaidAllocationRawV1,
	transaction exactPaidTransactionRawV1,
) (schema56projection.Allocation, error) {
	id, idErr := exactPaidProjectionUUIDV1(raw.ID)
	invoiceID, invoiceErr := exactPaidProjectionUUIDV1(raw.InvoiceID)
	transactionID, transactionErr := exactPaidProjectionUUIDV1(raw.BlockchainTransactionID)
	reservationID, reservationErr := exactPaidProjectionUUIDV1(raw.ReservationID)
	finalityID, finalityErr := exactPaidProjectionUUIDV1(raw.FinalityDecisionID)
	complianceID, complianceErr := exactPaidProjectionUUIDV1(raw.WalletComplianceCheckID)
	discoveryID, discoveryErr := exactPaidProjectionUUIDV1(raw.DiscoveryBatchID)
	allocated, allocatedErr := exactPaidProjectionNumericTextV1(raw.AllocatedAmountAtomic)
	transactionAmount, transactionAmountErr := exactPaidProjectionNumericTextV1(transaction.amountAtomic)
	matchDigest, matchErr := exactPaidProjectionDigestBytesV1(raw.MatchEvidenceSHA256)
	if idErr != nil || invoiceErr != nil || transactionErr != nil || reservationErr != nil ||
		finalityErr != nil || complianceErr != nil || discoveryErr != nil || allocatedErr != nil ||
		transactionAmountErr != nil || matchErr != nil || !raw.MatchContractVersion.Valid ||
		raw.MatchContractVersion.Int16 != 1 || raw.MatchMethod != "EXACT_AMOUNT" || raw.Status != "CONFIRMED" ||
		!raw.ConfirmedAt.Valid || !raw.ConfirmedAt.Time.Equal(raw.CreatedAt) || !raw.UpdatedAt.Equal(raw.CreatedAt) ||
		!sameExactPaidPGUUIDV1(raw.BlockchainTransactionID, transaction.id) ||
		allocated != transactionAmount ||
		raw.AllocationSequence.Valid || raw.EligibilityClass.Valid || raw.IdempotencyKeySHA256 != nil ||
		raw.CumulativeEvidenceSHA256 != nil || raw.DiscoveryEvidenceContractVersion.Valid ||
		raw.DiscoveryProvenanceTransactionID.Valid || raw.DiscoveryAggregationID.Valid ||
		raw.DiscoveryPromotionID.Valid || raw.ActivationAttestationID.Valid {
		return schema56projection.Allocation{}, errExactPaidPermanentObservationPGV1
	}
	projected := schema56projection.Allocation{
		ID: id, InvoiceID: invoiceID, BlockchainTransactionID: transactionID,
		Network: transaction.network, TxID: transaction.txID, EventIndex: transaction.eventIndex,
		AllocatedAmountAtomic: allocated, TransactionAmountAtomic: transactionAmount,
		MatchMethod: raw.MatchMethod, Status: raw.Status, MatchContractVersion: raw.MatchContractVersion.Int16,
		ReservationID:      reservationID,
		DiscoveryBatchID:   schema56projection.OptionalUUID{Value: discoveryID, Valid: true},
		FinalityDecisionID: finalityID, WalletComplianceCheckID: complianceID,
		MatchEvidenceSHA256: schema56projection.OptionalDigest{Value: matchDigest, Valid: true},
		ConfirmedAt:         raw.ConfirmedAt.Time, CreatedAt: raw.CreatedAt,
	}
	if _, err := schema56projection.EncodeLegacyV28ExactPaidAllocationV1(projected); err != nil {
		return schema56projection.Allocation{}, errExactPaidPermanentObservationPGV1
	}
	return projected, nil
}

func exactPaidProjectionDigestBytesV1(raw []byte) (schema56projection.Digest, error) {
	var digest schema56projection.Digest
	if len(raw) != len(digest) {
		return digest, errExactPaidPermanentObservationPGV1
	}
	copy(digest[:], raw)
	if bytes.Equal(digest[:], make([]byte, len(digest))) {
		return schema56projection.Digest{}, errExactPaidPermanentObservationPGV1
	}
	return digest, nil
}

func projectExactPaidHoldCreationRawV1(
	raw exactPaidFulfillmentHoldRawV1,
	receipt ExactPaidReceiptFieldsV1,
	paid schema56projection.ExactPaidInvoiceAuthoritySnapshotV1,
) (schema56projection.ExactPaidHoldCreationFieldsV1, error) {
	holdID, holdErr := exactPaidProjectionUUIDV1(raw.ID)
	invoiceID, invoiceErr := exactPaidProjectionUUIDV1(raw.InvoiceID)
	merchantID, merchantErr := exactPaidProjectionUUIDV1(raw.MerchantID)
	storeID, storeErr := exactPaidProjectionUUIDV1(raw.StoreID)
	ownerTime, ownerErr := time.Parse(exactPaidReceiptTimeLayoutV1, receipt.PaidAt)
	deadline, deadlineErr := time.Parse(exactPaidReceiptTimeLayoutV1, receipt.FulfillmentHoldDeadline)
	bindingsAbsent := !raw.WebhookEventID.Valid && !raw.WebhookDeliveryID.Valid && !raw.EventID.Valid && !raw.DeliveryID.Valid
	bindingsComplete := raw.WebhookEventID.Valid && raw.WebhookDeliveryID.Valid && raw.EventID.Valid && raw.DeliveryID.Valid
	if holdErr != nil || invoiceErr != nil || merchantErr != nil || storeErr != nil || ownerErr != nil || deadlineErr != nil ||
		exactPaidProjectionUUIDTextV1(holdID) != receipt.FulfillmentHoldID || raw.AckID != receipt.FulfillmentAckID ||
		invoiceID != paid.ID || merchantID != paid.MerchantID || storeID != paid.StoreID ||
		raw.InvoiceVersion != paid.InvoiceVersion || uint64(raw.InvoiceVersion) != receipt.PaidInvoiceVersion ||
		!raw.AckDeadline.Equal(deadline) || !raw.CreatedAt.Equal(ownerTime) || raw.Version < 1 ||
		raw.UpdatedAt.Before(raw.CreatedAt) || (!bindingsAbsent && !bindingsComplete) ||
		!validExactPaidCurrentHoldLifecycleV1(raw) {
		return schema56projection.ExactPaidHoldCreationFieldsV1{}, errExactPaidPermanentObservationPGV1
	}
	fields := schema56projection.ExactPaidHoldCreationFieldsV1{
		HoldID: holdID, AckID: raw.AckID, InvoiceID: invoiceID,
		MerchantID: merchantID, StoreID: storeID,
		PaidInvoiceVersion: raw.InvoiceVersion, OwnerTime: ownerTime,
	}
	encoded, err := schema56projection.EncodeV28ExactPaidHoldCreationV1(fields)
	if err != nil || !encoded.AckDeadline.Equal(deadline) ||
		exactPaidProjectionDigestTextV1(encoded.Hold.Digest) != receipt.FulfillmentHoldSHA256 {
		return schema56projection.ExactPaidHoldCreationFieldsV1{}, errExactPaidPermanentObservationPGV1
	}
	return fields, nil
}

func validExactPaidCurrentHoldLifecycleV1(raw exactPaidFulfillmentHoldRawV1) bool {
	if raw.AcknowledgedAt.Valid && raw.AcknowledgedAt.Time.Before(raw.CreatedAt) ||
		raw.ManualReviewAt.Valid && raw.ManualReviewAt.Time.Before(raw.CreatedAt) {
		return false
	}
	ackFactsAbsent := !raw.AcknowledgedAt.Valid && !raw.AcknowledgedByAPIKeyID.Valid &&
		!raw.ProcessingResult.Valid && !raw.MerchantOrderStatus.Valid &&
		raw.IdempotencyKeyHash == nil && raw.RequestFingerprint == nil
	ackFactsComplete := raw.AcknowledgedAt.Valid && raw.AcknowledgedByAPIKeyID.Valid &&
		raw.ProcessingResult.Valid && raw.MerchantOrderStatus.Valid &&
		len(raw.IdempotencyKeyHash) == 32 && len(raw.RequestFingerprint) == 32
	switch raw.State {
	case "HOLD_PENDING":
		return ackFactsAbsent && !raw.ManualReviewAt.Valid && raw.Version == 1
	case "ACKNOWLEDGED":
		return ackFactsComplete && !raw.ManualReviewAt.Valid && raw.Version >= 2
	case "MANUAL_REVIEW":
		return raw.ManualReviewAt.Valid && (ackFactsAbsent || ackFactsComplete) && raw.Version >= 2
	default:
		return false
	}
}

// projectExactPaidPermanentObservationPGV1 is the sole production bridge from
// the complete A25 PostgreSQL observation to the seven-family replay model.
// An absent receipt denotes no replay generation; once a receipt exists every
// immutable family must be present exactly once and must revalidate against
// both the frozen codecs and the sealed Admission/Fence authority.
func projectExactPaidPermanentObservationPGV1(
	complete exactPaidCompleteLockedFactsPGV1,
) (exactPaidReplayObservationV1, error) {
	receipts, acknowledgments, err := projectExactPaidPermanentReceiptAckPGV1(complete)
	if err != nil {
		return exactPaidReplayObservationV1{}, errExactPaidPermanentObservationPGV1
	}
	if len(receipts) == 0 {
		if len(acknowledgments) != 0 {
			return exactPaidReplayObservationV1{}, errExactPaidPermanentObservationPGV1
		}
		return exactPaidReplayObservationV1{}, nil
	}
	if len(receipts) != 1 || len(acknowledgments) != 1 || len(complete.locked.allocations) != 1 ||
		len(complete.locked.fulfillmentHolds) != 1 {
		return exactPaidReplayObservationV1{}, errExactPaidPermanentObservationPGV1
	}
	receipt, err := receipts[0].FieldsV1()
	if err != nil {
		return exactPaidReplayObservationV1{}, errExactPaidPermanentObservationPGV1
	}
	paid, err := exactPaidInvoiceBeforeProjectionV1(complete.locked.invoice)
	if err != nil || paid.Status != "PAID" || paid.FundingOutcome != "EXACT" ||
		paid.InvoiceVersion != int64(receipt.PaidInvoiceVersion) {
		return exactPaidReplayObservationV1{}, errExactPaidPermanentObservationPGV1
	}
	allocation, err := projectExactPaidAllocationRawV1(complete.locked.allocations[0], complete.locked.transaction)
	if err != nil {
		return exactPaidReplayObservationV1{}, errExactPaidPermanentObservationPGV1
	}
	history, err := projectExactPaidPermanentHistorySetV1(
		complete.locked.permanentHistory, receipt, allocation, complete.locked.transaction, paid,
	)
	if err != nil {
		return exactPaidReplayObservationV1{}, errExactPaidPermanentObservationPGV1
	}
	outbox, err := projectExactPaidPermanentOutboxSetV1(
		complete.locked.permanentOutbox, receipt, paid,
		complete.locked.paymentIntent.PaymentID, complete.locked.paymentIntent.ExternalOrderID,
		complete.locked.transaction,
	)
	if err != nil {
		return exactPaidReplayObservationV1{}, errExactPaidPermanentObservationPGV1
	}
	hold, err := projectExactPaidHoldCreationRawV1(complete.locked.fulfillmentHolds[0], receipt, paid)
	if err != nil {
		return exactPaidReplayObservationV1{}, errExactPaidPermanentObservationPGV1
	}

	observed := exactPaidReplayObservationV1{
		Receipts: receipts, PaidInvoices: []schema56projection.ExactPaidInvoiceAuthoritySnapshotV1{paid},
		Allocations:     []schema56projection.Allocation{allocation},
		HistorySets:     []schema56projection.ExactPaidHistorySetFieldsV1{history},
		OutboxSets:      []schema56projection.ExactPaidOutboxSetFieldsV1{outbox},
		HoldCreations:   []schema56projection.ExactPaidHoldCreationFieldsV1{hold},
		Acknowledgments: acknowledgments,
	}
	anchor, err := exactPaidSealedAuthorityAnchorFromCompleteV1(complete)
	if err != nil {
		return exactPaidReplayObservationV1{}, errExactPaidPermanentObservationPGV1
	}
	if _, err = validateV28ExactPaidReplayV1(anchor, observed); err != nil {
		return exactPaidReplayObservationV1{}, errExactPaidPermanentObservationPGV1
	}
	return observed, nil
}
