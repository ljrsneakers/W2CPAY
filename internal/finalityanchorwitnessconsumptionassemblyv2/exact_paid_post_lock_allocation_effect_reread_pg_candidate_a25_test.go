package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidPostLockAllocationEffectRereadCandidateA25V1 = "A25_PROGRESS_TEST_ONLY_A14_A15_NO_RELOCK_ALLOCATION_EFFECT_REREAD_V1"

const exactPaidExistingAllocationsRereadQueryCandidateA25V1 = `SELECT
  allocation_state.id,
  allocation_state.invoice_id,
  allocation_state.blockchain_transaction_id,
  allocation_state.allocated_amount_atomic,
  allocation_state.match_method,
  allocation_state.status,
  allocation_state.created_at,
  allocation_state.updated_at,
  allocation_state.finality_decision_id,
  allocation_state.reservation_id,
  allocation_state.discovery_batch_id,
  allocation_state.wallet_compliance_check_id,
  allocation_state.match_contract_version,
  allocation_state.match_evidence_sha256,
  allocation_state.confirmed_at,
  allocation_state.allocation_sequence,
  allocation_state.eligibility_class,
  allocation_state.idempotency_key_sha256,
  allocation_state.cumulative_evidence_sha256,
  allocation_state.discovery_evidence_contract_version,
  allocation_state.discovery_provenance_transaction_id,
  allocation_state.discovery_aggregation_id,
  allocation_state.discovery_promotion_id,
  allocation_state.activation_attestation_id
FROM payments.payment_allocations AS allocation_state
WHERE allocation_state.invoice_id = $1
ORDER BY allocation_state.allocation_sequence NULLS FIRST,
  allocation_state.id`

const exactPaidActiveDeliveryAttemptsRereadQueryCandidateA25V1 = `SELECT
  attempt_state.id,
  attempt_state.delivery_id,
  attempt_state.attempt_no,
  attempt_state.lease_generation,
  attempt_state.lease_owner,
  attempt_state.request_timestamp,
  attempt_state.protocol_signature_version,
  attempt_state.secret_version,
  attempt_state.started_at,
  attempt_state.lease_expires_at,
  attempt_state.completed_at,
  attempt_state.duration_ms,
  attempt_state.outcome,
  attempt_state.resolved_ip,
  attempt_state.remote_ip,
  attempt_state.response_status,
  attempt_state.response_body_digest,
  attempt_state.response_body_truncated,
  attempt_state.error_code,
  attempt_state.next_retry_at
FROM webhook.delivery_attempts AS attempt_state
JOIN webhook.deliveries AS delivery_scope
  ON delivery_scope.id = attempt_state.delivery_id
JOIN webhook.events AS event_scope
  ON event_scope.id = delivery_scope.webhook_event_id
WHERE event_scope.invoice_id = $1
  AND event_scope.event_type = 'payment.paid'
  AND attempt_state.outcome = 'IN_PROGRESS'
ORDER BY attempt_state.id`

const exactPaidDeliveriesRereadQueryCandidateA25V1 = `SELECT
  delivery_state.id,
  delivery_state.delivery_id,
  delivery_state.webhook_event_id,
  delivery_state.endpoint_id,
  delivery_state.endpoint_config_version,
  delivery_state.secret_version,
  delivery_state.callback_url_snapshot,
  delivery_state.status,
  delivery_state.attempt_count,
  delivery_state.next_attempt_at,
  delivery_state.lease_owner,
  delivery_state.lease_generation,
  delivery_state.locked_until,
  delivery_state.last_error_code,
  delivery_state.last_http_status,
  delivery_state.delivered_at,
  delivery_state.created_at,
  delivery_state.updated_at
FROM webhook.deliveries AS delivery_state
JOIN webhook.events AS event_scope
  ON event_scope.id = delivery_state.webhook_event_id
WHERE event_scope.invoice_id = $1
  AND event_scope.event_type = 'payment.paid'
ORDER BY delivery_state.id`

const exactPaidUnpublishedOutboxRereadQueryCandidateA25V1 = `SELECT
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
  AND outbox_state.event_type = 'payment.paid'
  AND outbox_state.state <> 'PUBLISHED'
ORDER BY outbox_state.id`

const exactPaidFulfillmentHoldRereadQueryCandidateA25V1 = `SELECT
  hold_state.id,
  hold_state.ack_id,
  hold_state.invoice_id,
  hold_state.merchant_id,
  hold_state.store_id,
  hold_state.webhook_event_id,
  hold_state.webhook_delivery_id,
  hold_state.event_id,
  hold_state.delivery_id,
  hold_state.invoice_version,
  hold_state.state,
  hold_state.ack_deadline,
  hold_state.acknowledged_at,
  hold_state.manual_review_at,
  hold_state.acknowledged_by_api_key_id,
  hold_state.processing_result,
  hold_state.merchant_order_status,
  hold_state.idempotency_key_hash,
  hold_state.request_fingerprint,
  hold_state.version,
  hold_state.created_at,
  hold_state.updated_at
FROM fulfillment.holds AS hold_state
WHERE hold_state.invoice_id = $1
ORDER BY hold_state.id`

type exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1 struct {
	Commerce    exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1
	Allocations []exactPaidAllocationRawCandidateA14V1
	Total       *big.Int
	Attempts    []exactPaidDeliveryAttemptRawCandidateA15V1
	Deliveries  []exactPaidDeliveryRawCandidateA15V1
	Outbox      []exactPaidOutboxRawCandidateA15V1
	Holds       []exactPaidFulfillmentHoldRawCandidateA15V1
}

var errExactPaidPostLockAllocationEffectRereadCandidateA25V1 = errors.New("exact-paid A25 post-lock A14-A15 allocation/effect reread invariant")

func exactPaidUUIDStrictlyOrderedCandidateA25V1(previous, current pgtype.UUID) bool {
	return previous.Valid && current.Valid && bytes.Compare(previous.Bytes[:], current.Bytes[:]) < 0
}

func validateExactPaidPostLockAllocationEffectRereadCandidateA25V1(value exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1) error {
	invoice := value.Commerce.Invoice
	if !invoice.ID.Valid || !value.Commerce.Merchant.ID.Valid || !value.Commerce.Store.ID.Valid ||
		value.Total == nil || !value.Commerce.Discovery.Head.Transaction.ID.Valid ||
		!value.Commerce.Discovery.Head.FinalityDecision.ID.Valid || !value.Commerce.Reservation.ID.Valid ||
		!value.Commerce.Compliance.ID.Valid || !value.Commerce.Discovery.Provenance.AggregationID.Valid ||
		!value.Commerce.Discovery.Aggregation.ID.Valid || !value.Commerce.Discovery.Promotion.ID.Valid ||
		!value.Commerce.Discovery.Attestation.ID.Valid {
		return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
	}
	recomputed, err := sumExactPaidAllocationSetAfterLockCandidateA14V1(value.Allocations)
	if err != nil || recomputed.Cmp(value.Total) != 0 {
		return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
	}
	seenSequences := map[int64]bool{}
	for index, allocation := range value.Allocations {
		if !allocation.ID.Valid || !allocation.InvoiceID.Valid || allocation.InvoiceID.Bytes != invoice.ID.Bytes ||
			!allocation.BlockchainTransactionID.Valid || allocation.BlockchainTransactionID.Bytes != value.Commerce.Discovery.Head.Transaction.ID.Bytes ||
			!allocation.FinalityDecisionID.Valid || allocation.FinalityDecisionID.Bytes != value.Commerce.Discovery.Head.FinalityDecision.ID.Bytes ||
			!allocation.ReservationID.Valid || allocation.ReservationID.Bytes != value.Commerce.Reservation.ID.Bytes ||
			!allocation.WalletComplianceCheckID.Valid || allocation.WalletComplianceCheckID.Bytes != value.Commerce.Compliance.ID.Bytes ||
			!allocation.DiscoveryProvenanceTransactionID.Valid || allocation.DiscoveryProvenanceTransactionID.Bytes != value.Commerce.Discovery.Head.Transaction.ID.Bytes ||
			!allocation.DiscoveryAggregationID.Valid || allocation.DiscoveryAggregationID.Bytes != value.Commerce.Discovery.Aggregation.ID.Bytes ||
			!allocation.DiscoveryPromotionID.Valid || allocation.DiscoveryPromotionID.Bytes != value.Commerce.Discovery.Promotion.ID.Bytes ||
			!allocation.ActivationAttestationID.Valid || allocation.ActivationAttestationID.Bytes != value.Commerce.Discovery.Attestation.ID.Bytes {
			return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
		}
		if allocation.AllocationSequence.Valid {
			if seenSequences[allocation.AllocationSequence.Int64] {
				return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
			}
			seenSequences[allocation.AllocationSequence.Int64] = true
		}
		if index > 0 {
			previous := value.Allocations[index-1]
			if previous.AllocationSequence.Valid && !allocation.AllocationSequence.Valid {
				return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
			}
			if previous.AllocationSequence.Valid && allocation.AllocationSequence.Valid &&
				(previous.AllocationSequence.Int64 > allocation.AllocationSequence.Int64 ||
					(previous.AllocationSequence.Int64 == allocation.AllocationSequence.Int64 && !exactPaidUUIDStrictlyOrderedCandidateA25V1(previous.ID, allocation.ID))) {
				return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
			}
			if previous.AllocationSequence.Valid == allocation.AllocationSequence.Valid &&
				previous.AllocationSequence.Int64 == allocation.AllocationSequence.Int64 &&
				!exactPaidUUIDStrictlyOrderedCandidateA25V1(previous.ID, allocation.ID) {
				return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
			}
		}
	}

	deliveriesByID := make(map[[16]byte]exactPaidDeliveryRawCandidateA15V1, len(value.Deliveries))
	for index, delivery := range value.Deliveries {
		if !delivery.ID.Valid || !delivery.WebhookEventID.Valid || delivery.DeliveryID == "" ||
			(index > 0 && !exactPaidUUIDStrictlyOrderedCandidateA25V1(value.Deliveries[index-1].ID, delivery.ID)) {
			return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
		}
		if _, duplicate := deliveriesByID[delivery.ID.Bytes]; duplicate {
			return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
		}
		deliveriesByID[delivery.ID.Bytes] = delivery
	}
	for index, attempt := range value.Attempts {
		if !attempt.ID.Valid || !attempt.DeliveryID.Valid || attempt.Outcome != "IN_PROGRESS" ||
			(index > 0 && !exactPaidUUIDStrictlyOrderedCandidateA25V1(value.Attempts[index-1].ID, attempt.ID)) {
			return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
		}
		if _, exists := deliveriesByID[attempt.DeliveryID.Bytes]; !exists {
			return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
		}
	}
	for index, outbox := range value.Outbox {
		if !outbox.ID.Valid || !outbox.AggregateID.Valid || outbox.AggregateID.Bytes != invoice.ID.Bytes ||
			outbox.AggregateType != "INVOICE" || outbox.EventType != "payment.paid" || outbox.State == "PUBLISHED" ||
			outbox.AggregateVersion != invoice.InvoiceVersion ||
			(index > 0 && !exactPaidUUIDStrictlyOrderedCandidateA25V1(value.Outbox[index-1].ID, outbox.ID)) {
			return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
		}
	}
	for index, hold := range value.Holds {
		if !hold.ID.Valid || !hold.InvoiceID.Valid || hold.InvoiceID.Bytes != invoice.ID.Bytes ||
			!hold.MerchantID.Valid || hold.MerchantID.Bytes != value.Commerce.Merchant.ID.Bytes ||
			!hold.StoreID.Valid || hold.StoreID.Bytes != value.Commerce.Store.ID.Bytes ||
			hold.InvoiceVersion != invoice.InvoiceVersion ||
			(index > 0 && !exactPaidUUIDStrictlyOrderedCandidateA25V1(value.Holds[index-1].ID, hold.ID)) {
			return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
		}
		if hold.WebhookDeliveryID.Valid {
			delivery, exists := deliveriesByID[hold.WebhookDeliveryID.Bytes]
			if !exists || !hold.WebhookEventID.Valid || hold.WebhookEventID.Bytes != delivery.WebhookEventID.Bytes ||
				(hold.DeliveryID.Valid && hold.DeliveryID.String != delivery.DeliveryID) {
				return errExactPaidPostLockAllocationEffectRereadCandidateA25V1
			}
		}
	}
	return nil
}

func acquireExactPaidPostLockAllocationEffectRereadCandidateA25V1(
	ctx context.Context,
	transaction pgx.Tx,
	commerce exactPaidPostLockCommerceInvoiceRereadCandidateA25ResultV1,
) (exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1, error) {
	if !commerce.Invoice.ID.Valid {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, errExactPaidPostLockAllocationEffectRereadCandidateA25V1
	}
	invoiceID := commerce.Invoice.ID
	allocationRows, err := transaction.Query(ctx, exactPaidExistingAllocationsRereadQueryCandidateA25V1, invoiceID)
	if err != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, err
	}
	allocations, err := scanExactPaidAllocationSetRawCandidateA14V1(allocationRows)
	if err != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, err
	}
	total, err := sumExactPaidAllocationSetAfterLockCandidateA14V1(allocations)
	if err != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, errExactPaidPostLockAllocationEffectRereadCandidateA25V1
	}
	attemptRows, err := transaction.Query(ctx, exactPaidActiveDeliveryAttemptsRereadQueryCandidateA25V1, invoiceID)
	if err != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, err
	}
	attempts, err := scanExactPaidA15SetV1(attemptRows, scanExactPaidDeliveryAttemptRawCandidateA15V1)
	if err != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, err
	}
	deliveryRows, err := transaction.Query(ctx, exactPaidDeliveriesRereadQueryCandidateA25V1, invoiceID)
	if err != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, err
	}
	deliveries, err := scanExactPaidA15SetV1(deliveryRows, scanExactPaidDeliveryRawCandidateA15V1)
	if err != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, err
	}
	outboxRows, err := transaction.Query(ctx, exactPaidUnpublishedOutboxRereadQueryCandidateA25V1, invoiceID)
	if err != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, err
	}
	outbox, err := scanExactPaidA15SetV1(outboxRows, scanExactPaidOutboxRawCandidateA15V1)
	if err != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, err
	}
	holdRows, err := transaction.Query(ctx, exactPaidFulfillmentHoldRereadQueryCandidateA25V1, invoiceID)
	if err != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, err
	}
	holds, err := scanExactPaidA15SetV1(holdRows, scanExactPaidFulfillmentHoldRawCandidateA15V1)
	if err != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, err
	}
	result := exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{
		Commerce: commerce, Allocations: allocations, Total: total,
		Attempts: attempts, Deliveries: deliveries, Outbox: outbox, Holds: holds,
	}
	if validateExactPaidPostLockAllocationEffectRereadCandidateA25V1(result) != nil {
		return exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1{}, errExactPaidPostLockAllocationEffectRereadCandidateA25V1
	}
	return result, nil
}

func TestExactPaidPostLockAllocationEffectRereadCandidateA25ShapeV1(t *testing.T) {
	if exactPaidPostLockAllocationEffectRereadCandidateA25V1 != "A25_PROGRESS_TEST_ONLY_A14_A15_NO_RELOCK_ALLOCATION_EFFECT_REREAD_V1" {
		t.Fatal("candidate A25 A14-A15 identity drifted")
	}
	queries := map[string]string{
		"allocations": exactPaidExistingAllocationsRereadQueryCandidateA25V1,
		"attempts":    exactPaidActiveDeliveryAttemptsRereadQueryCandidateA25V1,
		"deliveries":  exactPaidDeliveriesRereadQueryCandidateA25V1,
		"outbox":      exactPaidUnpublishedOutboxRereadQueryCandidateA25V1,
		"holds":       exactPaidFulfillmentHoldRereadQueryCandidateA25V1,
	}
	wantDigests := map[string]string{
		"allocations": "02a22fbcdbc76ead4e40b94b578d64e1c4be249434e4f469fb6523bed90f821d",
		"attempts":    "4872cfe14b01e84030c323939d622fd66bf5247854226445f2873518a69774d6",
		"deliveries":  "c77a6f5e695e6f45e9b3587ba6425629af4905aa6e580dbaa091f337e758ff61",
		"outbox":      "38b700e251ed79a398bcf7a7e4d521d068811881e485c3c3ea67a16d0f114983",
		"holds":       "eacf4d4b9773c330bf478258e9c789cab32dc330296393a48475f78baa1e976d",
	}
	for name, query := range queries {
		lower := strings.ToLower(query)
		for _, forbidden := range []string{"select *", " for update", " for share", "clock_timestamp", "statement_timestamp", "current_timestamp", "skip locked", "nowait", " sum(", "insert ", "update ", "delete ", "execute ", "format("} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A25 %s query contains forbidden post-lock mechanism %q", name, forbidden)
			}
		}
		if strings.Count(query, "$1") != 1 || strings.Contains(query, "$2") || strings.Count(query, "ORDER BY") != 1 {
			t.Fatalf("candidate A25 %s query parameter/order shape drifted", name)
		}
		if got := exactPaidRawQueryDigestCandidateA22V1(query); got != wantDigests[name] {
			t.Fatalf("candidate A25 %s query digest drifted: got %s want %s", name, got, wantDigests[name])
		}
	}
}

func TestExactPaidPostLockAllocationEffectRereadCandidateA25SourceOrderV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_allocation_effect_reread_pg_candidate_a25_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "acquireExactPaidPostLockAllocationEffectRereadCandidateA25V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"exactPaidExistingAllocationsRereadQueryCandidateA25V1",
		"exactPaidActiveDeliveryAttemptsRereadQueryCandidateA25V1",
		"exactPaidDeliveriesRereadQueryCandidateA25V1",
		"exactPaidUnpublishedOutboxRereadQueryCandidateA25V1",
		"exactPaidFulfillmentHoldRereadQueryCandidateA25V1",
		"validateExactPaidPostLockAllocationEffectRereadCandidateA25V1",
	)
	for _, forbidden := range []string{
		"exactPaidAcquireA14RetainedPrefixV1", "exactPaidAcquireA15RetainedPrefixV1",
		"projectExactPaidPostLockSourceCandidateA23V1", "clock_timestamp", ".Exec(", ".Commit(",
		"strings.Trim", "strings.Replace", "time.Now(",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A25 allocation/effect contains forbidden relock/stale/write mechanism %q", forbidden)
		}
	}
}

func TestExactPaidPostLockAllocationEffectRereadCandidateA25PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_POST_LOCK_ALLOCATION_EFFECT_REREAD_A25_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 post-lock A14-A15 reread A25 runtime DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA21V1(t, ctx, connection)
	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	locked, err := acquireExactPaidBusinessRootHandleCandidateA22V1(t, ctx, transaction, keys, "root.finality.primary")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := acquireExactPaidPostLockAuthorityRereadCandidateA25V1(ctx, transaction, locked)
	if err != nil {
		t.Fatal(err)
	}
	head, err := acquireExactPaidPostLockMoneyHeadRereadCandidateA25V1(ctx, transaction, locked, authority)
	if err != nil {
		t.Fatal(err)
	}
	discovery, err := acquireExactPaidPostLockDiscoveryActivationRereadCandidateA25V1(ctx, transaction, locked, head)
	if err != nil {
		t.Fatal(err)
	}
	commerce, err := acquireExactPaidPostLockCommerceInvoiceRereadCandidateA25V1(ctx, transaction, locked, authority, discovery)
	if err != nil {
		t.Fatal(err)
	}
	locked.Prefix.Money.A15.A14.Allocations = []exactPaidAllocationRawCandidateA14V1{{Status: "STALE"}}
	locked.Prefix.Money.A15.A14.Total = big.NewInt(99)
	locked.Prefix.Money.A15.Attempts = []exactPaidDeliveryAttemptRawCandidateA15V1{{Outcome: "STALE"}}
	locked.Prefix.Money.A15.Deliveries = []exactPaidDeliveryRawCandidateA15V1{{Status: "STALE"}}
	locked.Prefix.Money.A15.Outbox = []exactPaidOutboxRawCandidateA15V1{{State: "STALE"}}
	locked.Prefix.Money.A15.Holds = []exactPaidFulfillmentHoldRawCandidateA15V1{{State: "STALE"}}
	result, err := acquireExactPaidPostLockAllocationEffectRereadCandidateA25V1(ctx, transaction, commerce)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Allocations) != 0 || result.Total == nil || result.Total.Sign() != 0 ||
		len(result.Attempts) != 0 || len(result.Deliveries) != 0 || len(result.Outbox) != 0 || len(result.Holds) != 0 {
		t.Fatalf("candidate A25 A14-A15 projected stale A22 effect sets: %+v", result)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_ALLOCATION_EFFECT_A14_A15_REREAD_A25_PG16_OK|1")
}

func TestExactPaidPostLockAllocationEffectRereadCandidateA25RemainsTestOnlyV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, forbidden := range []string{exactPaidPostLockAllocationEffectRereadCandidateA25V1, "W2CPAY_EXACT_PAID_POST_LOCK_ALLOCATION_EFFECT_REREAD_A25_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A25 A14-A15 reread acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
