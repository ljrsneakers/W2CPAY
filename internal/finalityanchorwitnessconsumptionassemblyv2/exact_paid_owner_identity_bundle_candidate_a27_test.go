package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/schema56projection"
)

const exactPaidOwnerIdentityBundleCandidateA27V1 = "A27_TEST_ONLY_OWNER_IDENTITY_BUNDLE_SHAPE_AND_REPLAY_V1"

var exactPaidOwnerIdentitySlotOrderCandidateA27V1 = [...]string{
	"allocation_id",
	"history_detected_id", "history_confirming_id", "history_paid_id",
	"outbox_detected_id", "outbox_confirming_id", "outbox_paid_id",
	"event_detected_id", "event_confirming_id", "event_paid_id",
	"hold_id", "fulfillment_ack_id",
}

// exactPaidOwnerIdentityBundleCandidateA27FieldsV1 freezes only the complete
// typed bundle consumed after A26. It deliberately does not define how an
// owner obtains any identity and cannot authorize caller-supplied identities.
type exactPaidOwnerIdentityBundleCandidateA27FieldsV1 struct {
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

var errExactPaidOwnerIdentityBundleCandidateA27V1 = errors.New("exact-paid A27 owner identity bundle invariant")

func validateExactPaidOwnerIdentityBundleCandidateA27V1(
	clocked exactPaidPostLockOwnerClockCandidateA26ResultV1,
	bundle exactPaidOwnerIdentityBundleCandidateA27FieldsV1,
) error {
	if validateExactPaidPostLockOwnerClockCandidateA26V1(clocked) != nil ||
		!clocked.ClockAcquired ||
		clocked.Projection.Decision != exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 ||
		!reflect.DeepEqual(clocked.RemainingOwnerSlots, exactPaidOwnerIdentitySlotOrderCandidateA27V1[:]) {
		return errExactPaidOwnerIdentityBundleCandidateA27V1
	}

	generated := [...]schema56projection.UUID{
		bundle.AllocationID,
		bundle.DetectedHistoryID, bundle.ConfirmingHistoryID, bundle.PaidHistoryID,
		bundle.DetectedOutboxID, bundle.ConfirmingOutboxID, bundle.PaidOutboxID,
		bundle.HoldID,
	}
	projection := clocked.Projection
	occupied := [...]schema56projection.UUID{
		projection.InvoiceBefore.ID,
		projection.BlockchainTransactionID,
		projection.FinalityDecisionID,
		projection.DiscoveryBatchID,
		projection.DiscoveryAggregationID,
		projection.WalletComplianceCheckID,
		projection.InvoiceBefore.MerchantID,
		projection.InvoiceBefore.StoreID,
	}
	seen := make(map[schema56projection.UUID]struct{}, len(generated)+len(occupied))
	for _, identity := range occupied {
		if !identity.Valid() {
			return errExactPaidOwnerIdentityBundleCandidateA27V1
		}
		seen[identity] = struct{}{}
	}
	for _, identity := range generated {
		if !identity.Valid() {
			return errExactPaidOwnerIdentityBundleCandidateA27V1
		}
		if _, collision := seen[identity]; collision {
			return errExactPaidOwnerIdentityBundleCandidateA27V1
		}
		seen[identity] = struct{}{}
	}

	if !exactPaidOutboxEventIDV1.MatchString(bundle.DetectedEventID) ||
		!exactPaidOutboxEventIDV1.MatchString(bundle.ConfirmingEventID) ||
		!exactPaidOutboxEventIDV1.MatchString(bundle.PaidEventID) ||
		bundle.DetectedEventID == bundle.ConfirmingEventID ||
		bundle.DetectedEventID == bundle.PaidEventID ||
		bundle.ConfirmingEventID == bundle.PaidEventID ||
		!exactPaidFulfillmentAckIDV1.MatchString(bundle.FulfillmentAckID) {
		return errExactPaidOwnerIdentityBundleCandidateA27V1
	}
	return nil
}

func exactPaidOwnerIdentityBundleFromReceiptCandidateA27V1(
	receipt ExactPaidReceiptV1,
) (exactPaidOwnerIdentityBundleCandidateA27FieldsV1, error) {
	fields, err := receipt.FieldsV1()
	if err != nil {
		return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}, errExactPaidOwnerIdentityBundleCandidateA27V1
	}
	allocationID, err := exactPaidOwnerIdentityUUIDFromTextCandidateA27V1(fields.AllocationID)
	if err != nil {
		return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}, err
	}
	detectedHistoryID, err := exactPaidOwnerIdentityUUIDFromTextCandidateA27V1(fields.DetectedHistoryID)
	if err != nil {
		return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}, err
	}
	confirmingHistoryID, err := exactPaidOwnerIdentityUUIDFromTextCandidateA27V1(fields.ConfirmingHistoryID)
	if err != nil {
		return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}, err
	}
	paidHistoryID, err := exactPaidOwnerIdentityUUIDFromTextCandidateA27V1(fields.PaidHistoryID)
	if err != nil {
		return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}, err
	}
	detectedOutboxID, err := exactPaidOwnerIdentityUUIDFromTextCandidateA27V1(fields.DetectedOutboxID)
	if err != nil {
		return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}, err
	}
	confirmingOutboxID, err := exactPaidOwnerIdentityUUIDFromTextCandidateA27V1(fields.ConfirmingOutboxID)
	if err != nil {
		return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}, err
	}
	paidOutboxID, err := exactPaidOwnerIdentityUUIDFromTextCandidateA27V1(fields.PaidOutboxID)
	if err != nil {
		return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}, err
	}
	holdID, err := exactPaidOwnerIdentityUUIDFromTextCandidateA27V1(fields.FulfillmentHoldID)
	if err != nil {
		return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}, err
	}
	return exactPaidOwnerIdentityBundleCandidateA27FieldsV1{
		AllocationID:      allocationID,
		DetectedHistoryID: detectedHistoryID, ConfirmingHistoryID: confirmingHistoryID, PaidHistoryID: paidHistoryID,
		DetectedOutboxID: detectedOutboxID, ConfirmingOutboxID: confirmingOutboxID, PaidOutboxID: paidOutboxID,
		DetectedEventID: fields.DetectedOutboxEventID, ConfirmingEventID: fields.ConfirmingOutboxEventID,
		PaidEventID: fields.PaidOutboxEventID, HoldID: holdID, FulfillmentAckID: fields.FulfillmentAckID,
	}, nil
}

func exactPaidOwnerIdentityUUIDFromTextCandidateA27V1(value string) (schema56projection.UUID, error) {
	if !exactPaidUUIDV1.MatchString(value) {
		return schema56projection.UUID{}, errExactPaidOwnerIdentityBundleCandidateA27V1
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || len(raw) != len(schema56projection.UUID{}) {
		return schema56projection.UUID{}, errExactPaidOwnerIdentityBundleCandidateA27V1
	}
	var identity schema56projection.UUID
	copy(identity[:], raw)
	if !identity.Valid() {
		return schema56projection.UUID{}, errExactPaidOwnerIdentityBundleCandidateA27V1
	}
	return identity, nil
}

func exactPaidOwnerIdentityBundleMatchesReceiptCandidateA27V1(
	bundle exactPaidOwnerIdentityBundleCandidateA27FieldsV1,
	receipt ExactPaidReceiptV1,
) bool {
	replayed, err := exactPaidOwnerIdentityBundleFromReceiptCandidateA27V1(receipt)
	return err == nil && replayed == bundle
}

func TestExactPaidOwnerIdentityBundleCandidateA27ShapeV1(t *testing.T) {
	if exactPaidOwnerIdentityBundleCandidateA27V1 != "A27_TEST_ONLY_OWNER_IDENTITY_BUNDLE_SHAPE_AND_REPLAY_V1" {
		t.Fatal("candidate A27 identity drifted")
	}
	if reflect.TypeOf(exactPaidOwnerIdentityBundleCandidateA27FieldsV1{}).NumField() != 12 ||
		!reflect.DeepEqual(exactPaidOwnerIdentitySlotOrderCandidateA27V1[:], exactPaidRemainingOwnerSlotsCandidateA26V1(true)) {
		t.Fatal("candidate A27 lost the exact twelve-slot owner inventory")
	}
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_owner_identity_bundle_candidate_a27_test.go")
	for _, function := range []string{
		"validateExactPaidOwnerIdentityBundleCandidateA27V1",
		"exactPaidOwnerIdentityBundleFromReceiptCandidateA27V1",
		"exactPaidOwnerIdentityBundleMatchesReceiptCandidateA27V1",
	} {
		source := exactPaidFunctionSourceCandidateA18V1(t, path, function)
		for _, forbidden := range []string{
			"QueryRow(", ".Query(", ".Exec(", "uuid_v7", "gen_random", "crypto/rand", "time.Now(",
			"clock_timestamp", "INSERT ", "UPDATE ", "DELETE ", ".Commit(", "buildV28ExactPaidGenerationPlanV1",
		} {
			if strings.Contains(source, forbidden) {
				t.Fatalf("candidate A27 %s contains unassigned generator/write mechanism %q", function, forbidden)
			}
		}
	}
}

func TestExactPaidOwnerIdentityBundleCandidateA27RejectsInvalidOrCollidingIdentitiesV1(t *testing.T) {
	clocked, valid := exactPaidOwnerIdentityBundleFixtureCandidateA27V1(t)
	if err := validateExactPaidOwnerIdentityBundleCandidateA27V1(clocked, valid); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func(*exactPaidOwnerIdentityBundleCandidateA27FieldsV1)
	}{
		{"zero allocation", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.AllocationID = schema56projection.UUID{}
		}},
		{"duplicate history", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.PaidHistoryID = value.DetectedHistoryID
		}},
		{"duplicate outbox", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.PaidOutboxID = value.ConfirmingOutboxID
		}},
		{"cross-family duplicate", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) { value.HoldID = value.AllocationID }},
		{"invoice collision", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.AllocationID = clocked.Projection.InvoiceBefore.ID
		}},
		{"transaction collision", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.DetectedHistoryID = clocked.Projection.BlockchainTransactionID
		}},
		{"finality collision", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.ConfirmingHistoryID = clocked.Projection.FinalityDecisionID
		}},
		{"discovery collision", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.PaidHistoryID = clocked.Projection.DiscoveryBatchID
		}},
		{"compliance collision", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.DetectedOutboxID = clocked.Projection.WalletComplianceCheckID
		}},
		{"merchant collision", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.PaidOutboxID = clocked.Projection.InvoiceBefore.MerchantID
		}},
		{"store collision", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.HoldID = clocked.Projection.InvoiceBefore.StoreID
		}},
		{"event prefix", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.DetectedEventID = "event_" + strings.Repeat("1", 32)
		}},
		{"event uppercase", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.ConfirmingEventID = "evt_" + strings.Repeat("A", 32)
		}},
		{"event duplicate", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.PaidEventID = value.DetectedEventID
		}},
		{"ack prefix", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.FulfillmentAckID = "ack_" + strings.Repeat("1", 64)
		}},
		{"ack uppercase", func(value *exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
			value.FulfillmentAckID = "fack_" + strings.Repeat("A", 64)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := valid
			test.mutate(&value)
			if !errors.Is(validateExactPaidOwnerIdentityBundleCandidateA27V1(clocked, value), errExactPaidOwnerIdentityBundleCandidateA27V1) {
				t.Fatal("candidate A27 accepted an invalid or colliding identity bundle")
			}
		})
	}

	preClock := clocked
	preClock.OwnerClock = time.Time{}
	preClock.ClockAcquired = false
	preClock.Projection.Decision = exactPaidPostLockContainmentRequiredCandidateA23V1
	preClock.RemainingOwnerSlots = exactPaidRemainingOwnerSlotsCandidateA26V1(false)
	if !errors.Is(validateExactPaidOwnerIdentityBundleCandidateA27V1(preClock, valid), errExactPaidOwnerIdentityBundleCandidateA27V1) {
		t.Fatal("candidate A27 accepted identities outside the fresh post-clock path")
	}
}

func TestExactPaidOwnerIdentityBundleCandidateA27ReplayUsesPermanentReceiptV1(t *testing.T) {
	clocked, bundle := exactPaidOwnerIdentityBundleFixtureCandidateA27V1(t)
	if err := validateExactPaidOwnerIdentityBundleCandidateA27V1(clocked, bundle); err != nil {
		t.Fatal(err)
	}
	plan, err := buildV28ExactPaidGenerationPlanV1(exactPaidGenerationPlanFixtureV1(t))
	if err != nil {
		t.Fatal(err)
	}
	if !exactPaidOwnerIdentityBundleMatchesReceiptCandidateA27V1(bundle, plan.Receipt) {
		t.Fatal("candidate A27 did not recover the exact permanent receipt identity bundle")
	}
	changed := bundle
	changed.PaidEventID = "evt_" + strings.Repeat("f", 32)
	if exactPaidOwnerIdentityBundleMatchesReceiptCandidateA27V1(changed, plan.Receipt) {
		t.Fatal("candidate A27 accepted a regenerated replay identity")
	}
	if exactPaidOwnerIdentityBundleMatchesReceiptCandidateA27V1(bundle, ExactPaidReceiptV1{}) {
		t.Fatal("candidate A27 accepted an absent permanent receipt")
	}
}

func TestExactPaidOwnerIdentityBundleCandidateA27PG16CatalogV1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_OWNER_IDENTITY_BUNDLE_A27_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 owner identity bundle A27 runtime DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	rows, err := connection.Query(ctx, `
SELECT target.relation_name, target.column_name,
       pg_catalog.format_type(attribute_state.atttypid, attribute_state.atttypmod)
FROM (VALUES
  ('payments.payment_allocations', 'id'),
  ('payments.invoice_status_history', 'id'),
  ('infra.outbox_events', 'id'),
  ('infra.outbox_events', 'event_id'),
  ('fulfillment.holds', 'id'),
  ('fulfillment.holds', 'ack_id')
) AS target(relation_name, column_name)
JOIN pg_catalog.pg_class AS relation_state
  ON relation_state.oid = pg_catalog.to_regclass(target.relation_name)
JOIN pg_catalog.pg_attribute AS attribute_state
  ON attribute_state.attrelid = relation_state.oid
 AND attribute_state.attname = target.column_name
 AND attribute_state.attnum > 0
 AND NOT attribute_state.attisdropped
ORDER BY target.relation_name, target.column_name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	want := map[string]string{
		"fulfillment.holds.ack_id":           "character varying(70)",
		"fulfillment.holds.id":               "uuid",
		"infra.outbox_events.event_id":       "character varying(40)",
		"infra.outbox_events.id":             "uuid",
		"payments.invoice_status_history.id": "uuid",
		"payments.payment_allocations.id":    "uuid",
	}
	seen := make(map[string]string, len(want))
	for rows.Next() {
		var relation, column, dataType string
		if err = rows.Scan(&relation, &column, &dataType); err != nil {
			t.Fatal(err)
		}
		seen[relation+"."+column] = dataType
	}
	if rows.Err() != nil || !reflect.DeepEqual(seen, want) {
		t.Fatalf("candidate A27 Schema54 identity catalog drifted: got=%v want=%v err=%v", seen, want, rows.Err())
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_OWNER_IDENTITY_BUNDLE_A27_PG16_OK|1")
}

func TestExactPaidOwnerIdentityBundleCandidateA27RemainsTestOnlyV1(t *testing.T) {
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
			for _, forbidden := range []string{exactPaidOwnerIdentityBundleCandidateA27V1, "W2CPAY_EXACT_PAID_OWNER_IDENTITY_BUNDLE_A27_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A27 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func exactPaidOwnerIdentityBundleFixtureCandidateA27V1(
	t *testing.T,
) (exactPaidPostLockOwnerClockCandidateA26ResultV1, exactPaidOwnerIdentityBundleCandidateA27FieldsV1) {
	t.Helper()
	fields := exactPaidGenerationPlanFixtureV1(t)
	ownerClock := fields.Hold.OwnerTime
	projection := exactPaidPostLockSourceProjectionCandidateA23V1{
		Decision:                exactPaidPostLockFreshExactSourceEligibleCandidateA23V1,
		InvoiceBefore:           fields.InvoiceBefore,
		PaymentID:               fields.Outbox.PaymentID,
		ExternalOrderID:         fields.Outbox.OrderID,
		ReservationID:           fields.Allocation.ReservationID,
		BlockchainTransactionID: fields.Allocation.BlockchainTransactionID,
		FinalityDecisionID:      fields.Allocation.FinalityDecisionID,
		WalletComplianceCheckID: fields.Allocation.WalletComplianceCheckID,
		DiscoveryBatchID:        fields.History.DiscoveryBatchID,
		DiscoveryAggregationID:  fields.History.DiscoveryBatchID,
		MatchEvidenceSHA256:     hex.EncodeToString(fields.Allocation.MatchEvidenceSHA256.Value[:]),
		BlockTimestamp:          fields.History.BlockTimestamp,
		TransactionFirstSeenAt:  fields.History.TransactionFirstSeenAt,
		TransactionAmountAtomic: fields.Allocation.TransactionAmountAtomic,
		TxID:                    fields.Allocation.TxID,
		EventIndex:              fields.Allocation.EventIndex,
		BlockNumber:             fields.History.BlockNumber,
		Validity: exactPaidPostLockValidityBoundsCandidateA23V1{
			ManifestAFrom: ownerClock.Add(-time.Hour), ManifestAUntil: ownerClock.Add(time.Hour),
			ManifestBFrom: ownerClock.Add(-time.Hour), ManifestBUntil: ownerClock.Add(time.Hour),
			AttestationFrom: ownerClock.Add(-time.Hour), AttestationUntil: ownerClock.Add(time.Hour),
			RequestFrom: ownerClock.Add(-time.Hour), RequestUntil: ownerClock.Add(time.Hour),
			ComplianceFrom: ownerClock.Add(-time.Hour), ComplianceUntil: ownerClock.Add(time.Hour),
			ReservationFrom: ownerClock.Add(-time.Hour), ReservationUntil: ownerClock.Add(time.Hour),
		},
		MissingOwnerSlots: append([]string(nil), exactPaidMissingOwnerSlotsCandidateA23V1[:]...),
	}
	clocked := exactPaidPostLockOwnerClockCandidateA26ResultV1{
		Projection: projection, OwnerClock: ownerClock, ClockAcquired: true,
		RemainingOwnerSlots: exactPaidRemainingOwnerSlotsCandidateA26V1(true),
	}
	bundle := exactPaidOwnerIdentityBundleCandidateA27FieldsV1{
		AllocationID:        fields.Allocation.ID,
		DetectedHistoryID:   fields.History.DetectedHistoryID,
		ConfirmingHistoryID: fields.History.ConfirmingHistoryID,
		PaidHistoryID:       fields.History.PaidHistoryID,
		DetectedOutboxID:    fields.Outbox.DetectedOutboxID,
		ConfirmingOutboxID:  fields.Outbox.ConfirmingOutboxID,
		PaidOutboxID:        fields.Outbox.PaidOutboxID,
		DetectedEventID:     fields.Outbox.DetectedEventID,
		ConfirmingEventID:   fields.Outbox.ConfirmingEventID,
		PaidEventID:         fields.Outbox.PaidEventID,
		HoldID:              fields.Hold.HoldID,
		FulfillmentAckID:    fields.Hold.AckID,
	}
	return clocked, bundle
}
