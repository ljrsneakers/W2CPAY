package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

const exactPaidOwnerIdentityGeneratorQueryV1 = `SELECT
  pg_catalog.gen_random_uuid() AS allocation_id,
  pg_catalog.gen_random_uuid() AS history_detected_id,
  pg_catalog.gen_random_uuid() AS history_confirming_id,
  pg_catalog.gen_random_uuid() AS history_paid_id,
  pg_catalog.gen_random_uuid() AS outbox_detected_id,
  pg_catalog.gen_random_uuid() AS outbox_confirming_id,
  pg_catalog.gen_random_uuid() AS outbox_paid_id,
  'evt_' || pg_catalog.encode(public.gen_random_bytes(16), 'hex') AS event_detected_id,
  'evt_' || pg_catalog.encode(public.gen_random_bytes(16), 'hex') AS event_confirming_id,
  'evt_' || pg_catalog.encode(public.gen_random_bytes(16), 'hex') AS event_paid_id,
  pg_catalog.gen_random_uuid() AS hold_id,
  'fack_' || pg_catalog.encode(public.gen_random_bytes(32), 'hex') AS fulfillment_ack_id`

var errExactPaidOwnerIdentityGeneratorV1 = errors.New("exact-paid owner identity generator invariant")

var exactPaidOwnerIdentitySlotOrderV1 = [...]string{
	"allocation_id",
	"history_detected_id", "history_confirming_id", "history_paid_id",
	"outbox_detected_id", "outbox_confirming_id", "outbox_paid_id",
	"event_detected_id", "event_confirming_id", "event_paid_id",
	"hold_id", "fulfillment_ack_id",
}

type exactPaidOwnerIdentityBundleV1 struct {
	AllocationID        schema56projection.UUID
	DetectedHistoryID   schema56projection.UUID
	ConfirmingHistoryID schema56projection.UUID
	PaidHistoryID       schema56projection.UUID
	DetectedOutboxID    schema56projection.UUID
	ConfirmingOutboxID  schema56projection.UUID
	PaidOutboxID        schema56projection.UUID
	DetectedEventID     string
	ConfirmingEventID   string
	PaidEventID         string
	HoldID              schema56projection.UUID
	FulfillmentAckID    string
}

type exactPaidOwnerIdentityGeneratorResultV1 struct {
	Clocked             exactPaidPostLockOwnerClockResultV1
	Bundle              exactPaidOwnerIdentityBundleV1
	IdentitiesAcquired  bool
	RemainingOwnerSlots []string
}

func validateExactPaidOwnerIdentityBundleV1(clocked exactPaidPostLockOwnerClockResultV1, bundle exactPaidOwnerIdentityBundleV1) error {
	if validateExactPaidPostLockOwnerClockV1(clocked) != nil || !clocked.ClockAcquired ||
		clocked.Projection.Decision != exactPaidPostLockFreshSourceEligibleV1 ||
		len(clocked.RemainingOwnerSlots) != len(exactPaidOwnerIdentitySlotOrderV1) {
		return errExactPaidOwnerIdentityGeneratorV1
	}
	for index := range exactPaidOwnerIdentitySlotOrderV1 {
		if clocked.RemainingOwnerSlots[index] != exactPaidOwnerIdentitySlotOrderV1[index] {
			return errExactPaidOwnerIdentityGeneratorV1
		}
	}
	generated := [...]schema56projection.UUID{
		bundle.AllocationID,
		bundle.DetectedHistoryID, bundle.ConfirmingHistoryID, bundle.PaidHistoryID,
		bundle.DetectedOutboxID, bundle.ConfirmingOutboxID, bundle.PaidOutboxID,
		bundle.HoldID,
	}
	projection := clocked.Projection
	occupied := [...]schema56projection.UUID{
		projection.InvoiceBefore.ID, projection.BlockchainTransactionID, projection.FinalityDecisionID,
		projection.DiscoveryBatchID, projection.DiscoveryAggregationID, projection.WalletComplianceCheckID,
		projection.InvoiceBefore.MerchantID, projection.InvoiceBefore.StoreID,
	}
	seen := make(map[schema56projection.UUID]struct{}, len(generated)+len(occupied))
	for _, identity := range occupied {
		if !identity.Valid() {
			return errExactPaidOwnerIdentityGeneratorV1
		}
		seen[identity] = struct{}{}
	}
	for _, identity := range generated {
		if !identity.Valid() || identity[6]>>4 != 4 {
			return errExactPaidOwnerIdentityGeneratorV1
		}
		if _, collision := seen[identity]; collision {
			return errExactPaidOwnerIdentityGeneratorV1
		}
		seen[identity] = struct{}{}
	}
	if !exactPaidOutboxEventIDV1.MatchString(bundle.DetectedEventID) ||
		!exactPaidOutboxEventIDV1.MatchString(bundle.ConfirmingEventID) ||
		!exactPaidOutboxEventIDV1.MatchString(bundle.PaidEventID) ||
		bundle.DetectedEventID == bundle.ConfirmingEventID || bundle.DetectedEventID == bundle.PaidEventID ||
		bundle.ConfirmingEventID == bundle.PaidEventID || !exactPaidFulfillmentAckIDV1.MatchString(bundle.FulfillmentAckID) {
		return errExactPaidOwnerIdentityGeneratorV1
	}
	return nil
}

func exactPaidOwnerIdentityBundleFromRawV1(
	allocationID, detectedHistoryID, confirmingHistoryID, paidHistoryID pgtype.UUID,
	detectedOutboxID, confirmingOutboxID, paidOutboxID pgtype.UUID,
	detectedEventID, confirmingEventID, paidEventID string,
	holdID pgtype.UUID,
	fulfillmentAckID string,
) (exactPaidOwnerIdentityBundleV1, error) {
	rawUUIDs := [...]pgtype.UUID{
		allocationID, detectedHistoryID, confirmingHistoryID, paidHistoryID,
		detectedOutboxID, confirmingOutboxID, paidOutboxID, holdID,
	}
	projected := make([]schema56projection.UUID, len(rawUUIDs))
	for index, raw := range rawUUIDs {
		if !raw.Valid {
			return exactPaidOwnerIdentityBundleV1{}, errExactPaidOwnerIdentityGeneratorV1
		}
		projected[index] = schema56projection.UUID(raw.Bytes)
	}
	return exactPaidOwnerIdentityBundleV1{
		AllocationID: projected[0], DetectedHistoryID: projected[1], ConfirmingHistoryID: projected[2], PaidHistoryID: projected[3],
		DetectedOutboxID: projected[4], ConfirmingOutboxID: projected[5], PaidOutboxID: projected[6],
		DetectedEventID: detectedEventID, ConfirmingEventID: confirmingEventID, PaidEventID: paidEventID,
		HoldID: projected[7], FulfillmentAckID: fulfillmentAckID,
	}, nil
}

func validateExactPaidOwnerIdentityGeneratorV1(value exactPaidOwnerIdentityGeneratorResultV1) error {
	if validateExactPaidPostLockOwnerClockV1(value.Clocked) != nil {
		return errExactPaidOwnerIdentityGeneratorV1
	}
	if !value.IdentitiesAcquired {
		if value.Bundle != (exactPaidOwnerIdentityBundleV1{}) || value.Clocked.Projection.Decision == exactPaidPostLockFreshSourceEligibleV1 ||
			len(value.RemainingOwnerSlots) != len(value.Clocked.RemainingOwnerSlots) {
			return errExactPaidOwnerIdentityGeneratorV1
		}
		for index := range value.RemainingOwnerSlots {
			if value.RemainingOwnerSlots[index] != value.Clocked.RemainingOwnerSlots[index] {
				return errExactPaidOwnerIdentityGeneratorV1
			}
		}
		return nil
	}
	if value.Clocked.Projection.Decision != exactPaidPostLockFreshSourceEligibleV1 || !value.Clocked.ClockAcquired ||
		len(value.RemainingOwnerSlots) != 0 || validateExactPaidOwnerIdentityBundleV1(value.Clocked, value.Bundle) != nil {
		return errExactPaidOwnerIdentityGeneratorV1
	}
	return nil
}

// acquireExactPaidOwnerIdentityBundleV1 uses exactly one SQL statement and is
// a no-op for containment results.
func acquireExactPaidOwnerIdentityBundleV1(
	ctx context.Context,
	tx exactPaidLockedFactsPGTransactionV1,
	clocked exactPaidPostLockOwnerClockResultV1,
) (exactPaidOwnerIdentityGeneratorResultV1, error) {
	if ctx == nil || tx == nil || ctx.Err() != nil || validateExactPaidPostLockOwnerClockV1(clocked) != nil {
		return exactPaidOwnerIdentityGeneratorResultV1{}, errExactPaidOwnerIdentityGeneratorV1
	}
	result := exactPaidOwnerIdentityGeneratorResultV1{
		Clocked: clocked, RemainingOwnerSlots: append([]string(nil), clocked.RemainingOwnerSlots...),
	}
	if clocked.Projection.Decision != exactPaidPostLockFreshSourceEligibleV1 {
		if validateExactPaidOwnerIdentityGeneratorV1(result) != nil {
			return exactPaidOwnerIdentityGeneratorResultV1{}, errExactPaidOwnerIdentityGeneratorV1
		}
		return result, nil
	}
	var allocationID, detectedHistoryID, confirmingHistoryID, paidHistoryID pgtype.UUID
	var detectedOutboxID, confirmingOutboxID, paidOutboxID, holdID pgtype.UUID
	var detectedEventID, confirmingEventID, paidEventID, fulfillmentAckID string
	err := tx.queryRowV1(ctx, exactPaidOwnerIdentityGeneratorQueryV1).Scan(
		&allocationID, &detectedHistoryID, &confirmingHistoryID, &paidHistoryID,
		&detectedOutboxID, &confirmingOutboxID, &paidOutboxID,
		&detectedEventID, &confirmingEventID, &paidEventID, &holdID, &fulfillmentAckID,
	)
	if err != nil {
		return exactPaidOwnerIdentityGeneratorResultV1{}, err
	}
	bundle, err := exactPaidOwnerIdentityBundleFromRawV1(
		allocationID, detectedHistoryID, confirmingHistoryID, paidHistoryID,
		detectedOutboxID, confirmingOutboxID, paidOutboxID,
		detectedEventID, confirmingEventID, paidEventID, holdID, fulfillmentAckID,
	)
	if err != nil {
		return exactPaidOwnerIdentityGeneratorResultV1{}, err
	}
	result.Bundle = bundle
	result.IdentitiesAcquired = true
	result.RemainingOwnerSlots = nil
	if validateExactPaidOwnerIdentityGeneratorV1(result) != nil {
		return exactPaidOwnerIdentityGeneratorResultV1{}, errExactPaidOwnerIdentityGeneratorV1
	}
	return result, nil
}
