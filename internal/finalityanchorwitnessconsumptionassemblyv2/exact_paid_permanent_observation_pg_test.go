package finalityanchorwitnessconsumptionassemblyv2

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

func TestExactPaidPermanentObservationPGQueriesV1(t *testing.T) {
	queries := map[string]string{
		"history": exactPaidPermanentHistoryObservationQueryV1,
		"outbox":  exactPaidPermanentOutboxObservationQueryV1,
		"receipt": exactPaidWorkflowReceiptObservationQueryV1,
		"ack":     exactPaidConsumerAckObservationQueryV1,
	}
	for name, query := range queries {
		if strings.Contains(query, "SELECT *") || !strings.Contains(query, "ORDER BY") {
			t.Fatalf("%s query lost fixed projection/order", name)
		}
		if !strings.Contains(query, "FOR UPDATE") && !strings.Contains(query, "FOR KEY SHARE") {
			t.Fatalf("%s query is outside the A15 lock domain", name)
		}
	}
	for _, required := range []string{
		"history_state.invoice_version BETWEEN", "outbox_state.aggregate_version BETWEEN",
		"workflow_effect_receipts", "consumer_outbox_acks", "receipt_state.effect_id = $1", "ack_state.effect_id = $1",
	} {
		joined := strings.Join([]string{queries["history"], queries["outbox"], queries["receipt"], queries["ack"]}, "\n")
		if !strings.Contains(joined, required) {
			t.Fatalf("permanent observation query lost %q", required)
		}
	}
}

func TestExactPaidPermanentReceiptAndAckRawProjectionV1(t *testing.T) {
	_, observed, receiptRaw, receiptSHA := exactPaidReplayFixtureV1(t, "permanent-raw-projection", nil)
	fields, err := observed.Receipts[0].FieldsV1()
	if err != nil {
		t.Fatal(err)
	}
	paidAt, err := time.Parse(exactPaidReceiptTimeLayoutV1, fields.PaidAt)
	if err != nil {
		t.Fatal(err)
	}
	rawReceipt := exactPaidWorkflowReceiptRawV1{
		effectID: fields.EffectID, receiptRaw: receiptRaw,
		receiptSHA256: receiptSHA, appliedAt: paidAt,
	}
	projected, err := projectExactPaidWorkflowReceiptRawV1(
		rawReceipt, fields.BusinessRootID, fields.EffectID, fields.IntentID,
	)
	if err != nil {
		t.Fatal(err)
	}
	projectedSHA, err := projected.SHA256V1()
	if err != nil || projectedSHA != receiptSHA {
		t.Fatalf("projected receipt drift: sha=%s err=%v", projectedSHA, err)
	}

	rawAck := exactPaidConsumerAckRawV1{
		outboxID: fields.ProtectedConsumerOutboxID, effectID: fields.EffectID,
		receiptSHA256: receiptSHA, acknowledgedAt: paidAt,
	}
	ack, err := projectExactPaidConsumerAckRawV1(rawAck, fields.EffectID)
	if err != nil || ack.OutboxID != fields.ProtectedConsumerOutboxID || !ack.AcknowledgedAt.Equal(paidAt) {
		t.Fatalf("projected ack drift: ack=%+v err=%v", ack, err)
	}

	rawReceipt.receiptSHA256 = strings.Repeat("f", 64)
	if _, err := projectExactPaidWorkflowReceiptRawV1(rawReceipt, fields.BusinessRootID, fields.EffectID, fields.IntentID); !errors.Is(err, errExactPaidPermanentObservationPGV1) {
		t.Fatalf("receipt digest splice accepted: %v", err)
	}
	rawAck.acknowledgedAt = rawAck.acknowledgedAt.Add(time.Nanosecond)
	if _, err := projectExactPaidConsumerAckRawV1(rawAck, fields.EffectID); !errors.Is(err, errExactPaidPermanentObservationPGV1) {
		t.Fatalf("non-microsecond ACK time accepted: %v", err)
	}
}

func TestExactPaidPermanentAllocationRawProjectionV1(t *testing.T) {
	fields := exactPaidGenerationPlanFixtureV1(t)
	expected := fields.Allocation
	toPGUUID := func(value [16]byte) pgtype.UUID { return pgtype.UUID{Bytes: value, Valid: true} }
	var amount pgtype.Numeric
	if err := amount.Scan(expected.AllocatedAmountAtomic); err != nil {
		t.Fatal(err)
	}
	raw := exactPaidAllocationRawV1{
		ID: toPGUUID([16]byte(expected.ID)), InvoiceID: toPGUUID([16]byte(expected.InvoiceID)),
		BlockchainTransactionID: toPGUUID([16]byte(expected.BlockchainTransactionID)),
		AllocatedAmountAtomic:   amount, MatchMethod: expected.MatchMethod, Status: expected.Status,
		CreatedAt: expected.CreatedAt, UpdatedAt: expected.CreatedAt,
		FinalityDecisionID:      toPGUUID([16]byte(expected.FinalityDecisionID)),
		ReservationID:           toPGUUID([16]byte(expected.ReservationID)),
		DiscoveryBatchID:        toPGUUID([16]byte(expected.DiscoveryBatchID.Value)),
		WalletComplianceCheckID: toPGUUID([16]byte(expected.WalletComplianceCheckID)),
		MatchContractVersion:    pgtype.Int2{Int16: 1, Valid: true},
		MatchEvidenceSHA256:     append([]byte(nil), expected.MatchEvidenceSHA256.Value[:]...),
		ConfirmedAt:             pgtype.Timestamptz{Time: expected.ConfirmedAt, Valid: true},
	}
	transaction := exactPaidTransactionRawV1{
		id: raw.BlockchainTransactionID, network: expected.Network, txID: expected.TxID,
		eventIndex: expected.EventIndex, amountAtomic: amount,
	}
	projected, err := projectExactPaidAllocationRawV1(raw, transaction)
	if err != nil || !reflect.DeepEqual(projected, expected) {
		t.Fatalf("allocation projection drift: projected=%+v err=%v", projected, err)
	}
	raw.UpdatedAt = raw.UpdatedAt.Add(time.Microsecond)
	if _, err := projectExactPaidAllocationRawV1(raw, transaction); !errors.Is(err, errExactPaidPermanentObservationPGV1) {
		t.Fatalf("allocation mutable timestamp splice accepted: %v", err)
	}
}

func TestExactPaidPermanentHoldProjectsImmutableCreationAcrossLifecycleV1(t *testing.T) {
	_, observed, _, _ := exactPaidReplayFixtureV1(t, "permanent-hold-projection", nil)
	receipt, err := observed.Receipts[0].FieldsV1()
	if err != nil {
		t.Fatal(err)
	}
	paid := observed.PaidInvoices[0]
	creation := observed.HoldCreations[0]
	deadline, err := time.Parse(exactPaidReceiptTimeLayoutV1, receipt.FulfillmentHoldDeadline)
	if err != nil {
		t.Fatal(err)
	}
	toPGUUID := func(value [16]byte) pgtype.UUID { return pgtype.UUID{Bytes: value, Valid: true} }
	raw := exactPaidFulfillmentHoldRawV1{
		ID: toPGUUID([16]byte(creation.HoldID)), AckID: creation.AckID,
		InvoiceID: toPGUUID([16]byte(creation.InvoiceID)), MerchantID: toPGUUID([16]byte(creation.MerchantID)),
		StoreID: toPGUUID([16]byte(creation.StoreID)), InvoiceVersion: creation.PaidInvoiceVersion,
		State: "HOLD_PENDING", AckDeadline: deadline, Version: 1,
		CreatedAt: creation.OwnerTime, UpdatedAt: creation.OwnerTime,
	}
	projected, err := projectExactPaidHoldCreationRawV1(raw, receipt, paid)
	if err != nil || !reflect.DeepEqual(projected, creation) {
		t.Fatalf("initial Hold projection drift: projected=%+v err=%v", projected, err)
	}

	raw.WebhookEventID = toPGUUID([16]byte(paid.ExchangeRateQuoteID))
	raw.WebhookDeliveryID = toPGUUID([16]byte(paid.ChainAssetID))
	raw.EventID = pgtype.Text{String: receipt.PaidOutboxEventID, Valid: true}
	raw.DeliveryID = pgtype.Text{String: "delivery-bound", Valid: true}
	raw.State = "ACKNOWLEDGED"
	raw.AcknowledgedAt = pgtype.Timestamptz{Time: creation.OwnerTime.Add(time.Minute), Valid: true}
	raw.AcknowledgedByAPIKeyID = toPGUUID([16]byte(paid.WalletID))
	raw.ProcessingResult = pgtype.Text{String: "ACCEPTED", Valid: true}
	raw.MerchantOrderStatus = pgtype.Text{String: "PAID", Valid: true}
	raw.IdempotencyKeyHash = make([]byte, 32)
	raw.RequestFingerprint = make([]byte, 32)
	raw.Version = 2
	raw.UpdatedAt = creation.OwnerTime.Add(time.Minute)
	projected, err = projectExactPaidHoldCreationRawV1(raw, receipt, paid)
	if err != nil || !reflect.DeepEqual(projected, creation) {
		t.Fatalf("mutable acknowledged Hold changed creation projection: projected=%+v err=%v", projected, err)
	}
	raw.DeliveryID.Valid = false
	if _, err := projectExactPaidHoldCreationRawV1(raw, receipt, paid); !errors.Is(err, errExactPaidPermanentObservationPGV1) {
		t.Fatalf("partial delivery binding accepted: %v", err)
	}
}

func TestExactPaidPermanentHistoryProjectsExactPhysicalSetV1(t *testing.T) {
	_, observed, _, _ := exactPaidReplayFixtureV1(t, "permanent-history-projection", nil)
	receipt, err := observed.Receipts[0].FieldsV1()
	if err != nil {
		t.Fatal(err)
	}
	fields := observed.HistorySets[0]
	allocation := observed.Allocations[0]
	var amount pgtype.Numeric
	if err := amount.Scan(fields.AmountAtomic); err != nil {
		t.Fatal(err)
	}
	transaction := exactPaidTransactionRawV1{
		id:           pgtype.UUID{Bytes: [16]byte(fields.BlockchainTransactionID), Valid: true},
		amountAtomic: amount, txID: fields.TxID, eventIndex: fields.EventIndex,
		blockNumber: fields.BlockNumber, blockTimestamp: fields.BlockTimestamp, firstSeenAt: fields.TransactionFirstSeenAt,
	}
	snapshot, err := json.Marshal(map[string]any{
		"match_contract_version": 1, "allocation_id": exactPaidProjectionUUIDTextV1(fields.AllocationID),
		"blockchain_transaction_id":  exactPaidProjectionUUIDTextV1(fields.BlockchainTransactionID),
		"finality_decision_id":       exactPaidProjectionUUIDTextV1(fields.FinalityDecisionID),
		"discovery_batch_id":         exactPaidProjectionUUIDTextV1(fields.DiscoveryBatchID),
		"wallet_compliance_check_id": exactPaidProjectionUUIDTextV1(fields.WalletComplianceCheckID),
		"amount_atomic":              fields.AmountAtomic, "txid": fields.TxID, "event_index": fields.EventIndex,
		"block_number": exactPaidInt64TextV1(fields.BlockNumber), "block_timestamp": fields.BlockTimestamp.Format(time.RFC3339Nano),
		"delayed_detection": fields.PredecessorStatus == "EXPIRED" || fields.TransactionFirstSeenAt.After(fields.InvoiceExpiresAt),
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := [3]schema56projection.UUID{fields.DetectedHistoryID, fields.ConfirmingHistoryID, fields.PaidHistoryID}
	from := [3]string{fields.PredecessorStatus, "DETECTED", "CONFIRMING"}
	to := [3]string{"DETECTED", "CONFIRMING", "PAID"}
	reasons := [3]string{"V28_FINALIZED_EXACT_DETECTED", "V28_FINALIZED_EXACT_CONFIRMING", "V28_FINALIZED_EXACT_PAID"}
	rows := make([]exactPaidInvoiceStatusHistoryRawV1, 3)
	for index := range rows {
		rows[index] = exactPaidInvoiceStatusHistoryRawV1{
			ID: pgtype.UUID{Bytes: [16]byte(ids[index]), Valid: true}, InvoiceID: pgtype.UUID{Bytes: [16]byte(fields.InvoiceID), Valid: true},
			FromStatus: pgtype.Text{String: from[index], Valid: true}, ToStatus: to[index],
			InvoiceVersion: fields.PreviousInvoiceVersion + int64(index) + 1,
			CauseType:      "CHAIN_EVENT", CauseID: transaction.id, ActorType: "SYSTEM", ReasonCode: reasons[index],
			Snapshot: append([]byte(nil), snapshot...), CreatedAt: fields.OwnerTime,
		}
	}
	projected, err := projectExactPaidPermanentHistorySetV1(rows, receipt, allocation, transaction, observed.PaidInvoices[0])
	if err != nil || !reflect.DeepEqual(projected, fields) {
		t.Fatalf("History projection drift: projected=%+v err=%v", projected, err)
	}
	rows[1].Snapshot = append(rows[1].Snapshot[:len(rows[1].Snapshot)-1], []byte(`,"extra":true}`)...)
	if _, err := projectExactPaidPermanentHistorySetV1(rows, receipt, allocation, transaction, observed.PaidInvoices[0]); !errors.Is(err, errExactPaidPermanentHistoryProjectionV1) {
		t.Fatalf("History snapshot extra key accepted: %v", err)
	}
}

func TestExactPaidPermanentOutboxProjectsImmutableLogicalSetV1(t *testing.T) {
	_, observed, _, _ := exactPaidReplayFixtureV1(t, "permanent-outbox-projection", nil)
	receipt, err := observed.Receipts[0].FieldsV1()
	if err != nil {
		t.Fatal(err)
	}
	fields := observed.OutboxSets[0]
	paid := observed.PaidInvoices[0]
	transaction := exactPaidTransactionRawV1{
		txID: fields.TxID, eventIndex: fields.EventIndex, blockNumber: fields.BlockNumber,
		blockTimestamp: fields.BlockTimestamp,
	}
	ids := [3]schema56projection.UUID{fields.DetectedOutboxID, fields.ConfirmingOutboxID, fields.PaidOutboxID}
	events := [3]string{fields.DetectedEventID, fields.ConfirmingEventID, fields.PaidEventID}
	statuses := [3]string{"DETECTED", "CONFIRMING", "PAID"}
	types := [3]string{"payment.detected", "payment.confirming", "payment.paid"}
	rows := make([]exactPaidOutboxRawV1, 3)
	for index := range rows {
		var paidAt any
		if index == 2 {
			paidAt = fields.OwnerTime.Format(time.RFC3339Nano)
		}
		payload, marshalErr := json.Marshal(map[string]any{
			"match_contract_version": 1, "payment_id": fields.PaymentID, "invoice_no": fields.InvoiceNo,
			"order_id": fields.OrderID, "status": statuses[index], "funding_outcome": "EXACT",
			"invoice_version": fields.PreviousInvoiceVersion + int64(index) + 1,
			"network":         fields.Network, "asset": fields.Asset, "token_contract": fields.TokenContract,
			"address": fields.Address, "expected_amount_atomic": fields.ExpectedAmountAtomic,
			"received_amount_atomic": fields.ExpectedAmountAtomic, "txid": fields.TxID,
			"event_index": fields.EventIndex, "block_number": exactPaidInt64TextV1(fields.BlockNumber),
			"block_timestamp": fields.BlockTimestamp.Format(time.RFC3339Nano), "paid_at": paidAt,
		})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		rows[index] = exactPaidOutboxRawV1{
			ID: pgtype.UUID{Bytes: [16]byte(ids[index]), Valid: true}, EventID: events[index],
			AggregateType: "INVOICE", AggregateID: pgtype.UUID{Bytes: [16]byte(fields.InvoiceID), Valid: true},
			AggregateVersion: fields.PreviousInvoiceVersion + int64(index) + 1,
			EventType:        types[index], Payload: payload, State: "PENDING", AvailableAt: fields.OwnerTime,
			CreatedAt: fields.OwnerTime,
		}
	}
	projected, err := projectExactPaidPermanentOutboxSetV1(rows, receipt, paid, fields.PaymentID, fields.OrderID, transaction)
	if err != nil || !reflect.DeepEqual(projected, fields) {
		t.Fatalf("Outbox projection drift: projected=%+v err=%v", projected, err)
	}

	// Legitimate dispatcher progress is deliberately outside the receipt's
	// immutable logical-row digest and cannot change the projected creation set.
	rows[0].State = "PUBLISHED"
	rows[0].AttemptCount = 3
	rows[0].PublishedAt = pgtype.Timestamptz{Time: fields.OwnerTime.Add(time.Minute), Valid: true}
	projected, err = projectExactPaidPermanentOutboxSetV1(rows, receipt, paid, fields.PaymentID, fields.OrderID, transaction)
	if err != nil || !reflect.DeepEqual(projected, fields) {
		t.Fatalf("mutable dispatch state changed Outbox projection: projected=%+v err=%v", projected, err)
	}

	rows[1].Payload = append(rows[1].Payload[:len(rows[1].Payload)-1], []byte(`,"extra":true}`)...)
	if _, err := projectExactPaidPermanentOutboxSetV1(rows, receipt, paid, fields.PaymentID, fields.OrderID, transaction); !errors.Is(err, errExactPaidPermanentOutboxProjectionV1) {
		t.Fatalf("Outbox payload extra key accepted: %v", err)
	}
}

func TestExactPaidPermanentObservationIsInCompleteA25EqualityV1(t *testing.T) {
	loader, err := os.ReadFile("exact_paid_locked_facts_pg_loader.go")
	if err != nil {
		t.Fatal(err)
	}
	reread, err := os.ReadFile("exact_paid_post_lock_complete_reread_pg.go")
	if err != nil {
		t.Fatal(err)
	}
	loaderText, rereadText := string(loader), string(reread)
	for _, field := range []string{"permanentHistory", "permanentOutbox", "workflowReceipts", "consumerAcks"} {
		if !strings.Contains(loaderText, field) || !strings.Contains(rereadText, "reflect.DeepEqual(locked."+field+", reread."+field+")") {
			t.Fatalf("permanent observation %s escaped complete-A25 equality", field)
		}
	}
	order := []string{
		"queryExactPaidAllocationsPGV1", "queryExactPaidPermanentHistoryPGV1",
		"queryExactPaidPermanentOutboxPGV1", "queryExactPaidEffectSetPGV1(ctx, tx, exactPaidFulfillmentHoldRawQueryV1",
		"queryExactPaidWorkflowReceiptsPGV1", "queryExactPaidConsumerAcksPGV1",
	}
	position := -1
	for _, anchor := range order {
		next := strings.Index(loaderText, anchor)
		if next <= position {
			t.Fatalf("permanent observation lock order drift at %q", anchor)
		}
		position = next
	}
}

func TestExactPaidPermanentReceiptAckProjectorOwnsSealedAuthorityV1(t *testing.T) {
	source, err := os.ReadFile("exact_paid_permanent_observation_pg.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"exactPaidSealedAuthorityAnchorFromCompleteV1", "anchor.Handle.FieldsV2()",
		"anchor.Stored.FieldsV2()", "ParseCanonicalExactPaidReceiptV1",
		"subtle.ConstantTimeCompare", "raw.appliedAt.Equal(paidAt)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("permanent receipt/ACK projector lost %q", required)
		}
	}
}

func TestExactPaidPermanentSevenFamilyProjectorRejectsUnsealedCompleteV1(t *testing.T) {
	if _, err := projectExactPaidPermanentObservationPGV1(exactPaidCompleteLockedFactsPGV1{}); !errors.Is(err, errExactPaidPermanentObservationPGV1) {
		t.Fatalf("unsealed complete observation accepted: %v", err)
	}
	source, err := os.ReadFile("exact_paid_permanent_observation_pg.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"projectExactPaidPermanentReceiptAckPGV1(complete)",
		"projectExactPaidAllocationRawV1", "projectExactPaidPermanentHistorySetV1",
		"projectExactPaidPermanentOutboxSetV1", "projectExactPaidHoldCreationRawV1",
		"validateV28ExactPaidReplayV1(anchor, observed)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("seven-family permanent projector lost %q", required)
		}
	}
}
