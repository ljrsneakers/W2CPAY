package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const exactPaidPostLockOwnerClockCandidateA26V1 = "A26_TEST_ONLY_ONE_POST_LOCK_DATABASE_OWNER_CLOCK_V1"

const exactPaidPostLockOwnerClockQueryCandidateA26V1 = `SELECT clock_timestamp()`

type exactPaidPostLockOwnerClockCandidateA26ResultV1 struct {
	Projection          exactPaidPostLockSourceProjectionCandidateA23V1
	OwnerClock          time.Time
	ClockAcquired       bool
	RemainingOwnerSlots []string
}

var errExactPaidPostLockOwnerClockCandidateA26V1 = errors.New("exact-paid A26 post-lock owner clock invariant")

func exactPaidRemainingOwnerSlotsCandidateA26V1(clockAcquired bool) []string {
	values := make([]string, 0, len(exactPaidMissingOwnerSlotsCandidateA23V1))
	for _, slot := range exactPaidMissingOwnerSlotsCandidateA23V1 {
		if clockAcquired && slot == "owner_clock" {
			continue
		}
		values = append(values, slot)
	}
	return values
}

func exactPaidOwnerClockWithinValidityCandidateA26V1(
	clock time.Time,
	bounds exactPaidPostLockValidityBoundsCandidateA23V1,
) bool {
	return !clock.IsZero() &&
		!clock.Before(bounds.ManifestAFrom) && clock.Before(bounds.ManifestAUntil) &&
		!clock.Before(bounds.ManifestBFrom) && clock.Before(bounds.ManifestBUntil) &&
		!clock.Before(bounds.AttestationFrom) && clock.Before(bounds.AttestationUntil) &&
		!clock.Before(bounds.RequestFrom) && clock.Before(bounds.RequestUntil) &&
		!clock.Before(bounds.ComplianceFrom) && clock.Before(bounds.ComplianceUntil) &&
		!clock.Before(bounds.ReservationFrom) && clock.Before(bounds.ReservationUntil)
}

func validateExactPaidPostLockOwnerClockCandidateA26V1(value exactPaidPostLockOwnerClockCandidateA26ResultV1) error {
	wantSlots := exactPaidRemainingOwnerSlotsCandidateA26V1(value.ClockAcquired)
	if !reflect.DeepEqual(value.RemainingOwnerSlots, wantSlots) {
		return errExactPaidPostLockOwnerClockCandidateA26V1
	}
	if !value.ClockAcquired {
		if !value.OwnerClock.IsZero() || value.Projection.Decision == exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 {
			return errExactPaidPostLockOwnerClockCandidateA26V1
		}
		return nil
	}
	if value.OwnerClock.IsZero() || value.OwnerClock.Location() != time.UTC || value.OwnerClock.Nanosecond()%1000 != 0 ||
		(value.Projection.Decision != exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 &&
			value.Projection.Decision != exactPaidPostLockContainmentRequiredCandidateA23V1) {
		return errExactPaidPostLockOwnerClockCandidateA26V1
	}
	withinValidity := exactPaidOwnerClockWithinValidityCandidateA26V1(value.OwnerClock, value.Projection.Validity)
	if withinValidity != (value.Projection.Decision == exactPaidPostLockFreshExactSourceEligibleCandidateA23V1) {
		return errExactPaidPostLockOwnerClockCandidateA26V1
	}
	return nil
}

func acquireExactPaidPostLockOwnerClockCandidateA26V1(
	ctx context.Context,
	transaction pgx.Tx,
	input exactPaidPostLockCompleteRereadCandidateA25ResultV1,
) (exactPaidPostLockOwnerClockCandidateA26ResultV1, error) {
	projection, err := projectExactPaidPostLockSourceFromA25CandidateA23V2(input)
	if err != nil {
		return exactPaidPostLockOwnerClockCandidateA26ResultV1{}, errExactPaidPostLockOwnerClockCandidateA26V1
	}
	result := exactPaidPostLockOwnerClockCandidateA26ResultV1{
		Projection: projection, RemainingOwnerSlots: exactPaidRemainingOwnerSlotsCandidateA26V1(false),
	}
	if projection.Decision != exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 {
		if validateExactPaidPostLockOwnerClockCandidateA26V1(result) != nil {
			return exactPaidPostLockOwnerClockCandidateA26ResultV1{}, errExactPaidPostLockOwnerClockCandidateA26V1
		}
		return result, nil
	}
	var ownerClock time.Time
	if err = transaction.QueryRow(ctx, exactPaidPostLockOwnerClockQueryCandidateA26V1).Scan(&ownerClock); err != nil {
		return exactPaidPostLockOwnerClockCandidateA26ResultV1{}, err
	}
	result.OwnerClock = ownerClock.UTC()
	result.ClockAcquired = true
	result.RemainingOwnerSlots = exactPaidRemainingOwnerSlotsCandidateA26V1(true)
	if !exactPaidOwnerClockWithinValidityCandidateA26V1(result.OwnerClock, projection.Validity) {
		result.Projection.Decision = exactPaidPostLockContainmentRequiredCandidateA23V1
	}
	if validateExactPaidPostLockOwnerClockCandidateA26V1(result) != nil {
		return exactPaidPostLockOwnerClockCandidateA26ResultV1{}, errExactPaidPostLockOwnerClockCandidateA26V1
	}
	return result, nil
}

type exactPaidOwnerClockCountingTxCandidateA26V1 struct {
	pgx.Tx
	Queries []string
}

func (transaction *exactPaidOwnerClockCountingTxCandidateA26V1) QueryRow(
	ctx context.Context,
	sql string,
	args ...any,
) pgx.Row {
	transaction.Queries = append(transaction.Queries, sql)
	return transaction.Tx.QueryRow(ctx, sql, args...)
}

var errExactPaidOwnerClockProbeCandidateA26V1 = errors.New("exact-paid A26 owner-clock probe")

type exactPaidOwnerClockErrorRowCandidateA26V1 struct{}

func (exactPaidOwnerClockErrorRowCandidateA26V1) Scan(...any) error {
	return errExactPaidOwnerClockProbeCandidateA26V1
}

type exactPaidOwnerClockFailingTxCandidateA26V1 struct {
	pgx.Tx
	Calls int
}

func (transaction *exactPaidOwnerClockFailingTxCandidateA26V1) QueryRow(
	context.Context,
	string,
	...any,
) pgx.Row {
	transaction.Calls++
	return exactPaidOwnerClockErrorRowCandidateA26V1{}
}

func TestExactPaidPostLockOwnerClockCandidateA26ShapeV1(t *testing.T) {
	if exactPaidPostLockOwnerClockCandidateA26V1 != "A26_TEST_ONLY_ONE_POST_LOCK_DATABASE_OWNER_CLOCK_V1" {
		t.Fatal("candidate A26 identity drifted")
	}
	if got := exactPaidRawQueryDigestCandidateA22V1(exactPaidPostLockOwnerClockQueryCandidateA26V1); got != "2461f8bb8070d8f1e4e669943dfb1cc042ed3e05c56721efdd125ae68b55f78c" {
		t.Fatalf("candidate A26 owner-clock query digest drifted: %s", got)
	}
	if strings.Count(exactPaidPostLockOwnerClockQueryCandidateA26V1, "clock_timestamp()") != 1 ||
		strings.Contains(strings.ToLower(exactPaidPostLockOwnerClockQueryCandidateA26V1), "current_timestamp") {
		t.Fatal("candidate A26 lost its one owner clock")
	}
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_owner_clock_pg_candidate_a26_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "acquireExactPaidPostLockOwnerClockCandidateA26V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"projectExactPaidPostLockSourceFromA25CandidateA23V2",
		"exactPaidPostLockOwnerClockQueryCandidateA26V1",
		"exactPaidOwnerClockWithinValidityCandidateA26V1",
	)
	if !strings.Contains(source, "validateExactPaidPostLockOwnerClockCandidateA26V1") {
		t.Fatal("candidate A26 lost result validation")
	}
	for _, forbidden := range []string{
		"time.Now(", "time.Since(", "current_timestamp", "statement_timestamp", "transaction_timestamp",
		"gen_random_uuid", ".Exec(", ".Commit(", "acquireExactPaidBusinessRootHandleCandidateA22V1",
		"acquireExactPaidPostLockCompleteRereadCandidateA25V1",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A26 contains forbidden clock/write/relock mechanism %q", forbidden)
		}
	}
}

func TestExactPaidPostLockOwnerClockCandidateA26ValidityIsHalfOpenV1(t *testing.T) {
	clock := time.Date(2026, time.August, 24, 12, 0, 0, 123456000, time.UTC)
	bounds := exactPaidPostLockValidityBoundsCandidateA23V1{
		ManifestAFrom: clock, ManifestAUntil: clock.Add(time.Hour),
		ManifestBFrom: clock, ManifestBUntil: clock.Add(time.Hour),
		AttestationFrom: clock, AttestationUntil: clock.Add(time.Hour),
		RequestFrom: clock, RequestUntil: clock.Add(time.Hour),
		ComplianceFrom: clock, ComplianceUntil: clock.Add(time.Hour),
		ReservationFrom: clock, ReservationUntil: clock.Add(time.Hour),
	}
	if !exactPaidOwnerClockWithinValidityCandidateA26V1(clock, bounds) {
		t.Fatal("candidate A26 rejected an inclusive validity start")
	}
	tests := []struct {
		name   string
		mutate func(*exactPaidPostLockValidityBoundsCandidateA23V1)
	}{
		{"manifest A before start", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) {
			value.ManifestAFrom = clock.Add(time.Microsecond)
		}},
		{"manifest A at end", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) { value.ManifestAUntil = clock }},
		{"manifest B before start", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) {
			value.ManifestBFrom = clock.Add(time.Microsecond)
		}},
		{"manifest B at end", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) { value.ManifestBUntil = clock }},
		{"attestation before start", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) {
			value.AttestationFrom = clock.Add(time.Microsecond)
		}},
		{"attestation at end", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) { value.AttestationUntil = clock }},
		{"request before start", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) {
			value.RequestFrom = clock.Add(time.Microsecond)
		}},
		{"request at end", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) { value.RequestUntil = clock }},
		{"compliance before start", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) {
			value.ComplianceFrom = clock.Add(time.Microsecond)
		}},
		{"compliance at end", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) { value.ComplianceUntil = clock }},
		{"reservation before start", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) {
			value.ReservationFrom = clock.Add(time.Microsecond)
		}},
		{"reservation at end", func(value *exactPaidPostLockValidityBoundsCandidateA23V1) { value.ReservationUntil = clock }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := bounds
			test.mutate(&value)
			if exactPaidOwnerClockWithinValidityCandidateA26V1(clock, value) {
				t.Fatal("candidate A26 accepted an out-of-window owner clock")
			}
		})
	}
}

func TestExactPaidPostLockOwnerClockCandidateA26PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_POST_LOCK_OWNER_CLOCK_A26_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 post-lock owner clock A26 runtime DSN is not set")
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
	complete, err := acquireExactPaidPostLockCompleteRereadCandidateA25V1(ctx, transaction, locked)
	if err != nil {
		t.Fatal(err)
	}
	failing := &exactPaidOwnerClockFailingTxCandidateA26V1{Tx: transaction}
	if _, clockErr := acquireExactPaidPostLockOwnerClockCandidateA26V1(ctx, failing, complete); !errors.Is(clockErr, errExactPaidOwnerClockProbeCandidateA26V1) || failing.Calls != 1 {
		t.Fatalf("candidate A26 retried or hid owner-clock failure: calls=%d err=%v", failing.Calls, clockErr)
	}
	counting := &exactPaidOwnerClockCountingTxCandidateA26V1{Tx: transaction}
	before := time.Now().UTC().Add(-time.Second)
	result, err := acquireExactPaidPostLockOwnerClockCandidateA26V1(ctx, counting, complete)
	after := time.Now().UTC().Add(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Projection.Decision != exactPaidPostLockFreshExactSourceEligibleCandidateA23V1 ||
		!result.ClockAcquired || result.OwnerClock.Before(before) || result.OwnerClock.After(after) ||
		len(counting.Queries) != 1 || counting.Queries[0] != exactPaidPostLockOwnerClockQueryCandidateA26V1 ||
		len(result.RemainingOwnerSlots) != 12 || result.RemainingOwnerSlots[0] != "allocation_id" {
		t.Fatalf("candidate A26 did not acquire exactly one post-lock owner clock: result=%+v queries=%v", result, counting.Queries)
	}

	containedInput := complete
	containedInput.Collisions.Effects.Commerce.Invoice.Status = "EXPIRED"
	containedTx := &exactPaidOwnerClockCountingTxCandidateA26V1{Tx: transaction}
	contained, err := acquireExactPaidPostLockOwnerClockCandidateA26V1(ctx, containedTx, containedInput)
	if err != nil || contained.Projection.Decision != exactPaidPostLockContainmentRequiredCandidateA23V1 ||
		contained.ClockAcquired || len(containedTx.Queries) != 0 || len(contained.RemainingOwnerSlots) != 13 {
		t.Fatalf("candidate A26 acquired owner clock for pre-clock containment: result=%+v queries=%v err=%v", contained, containedTx.Queries, err)
	}

	expiredInput := complete
	expiredInput.Collisions.Effects.Commerce.Compliance.ValidUntil = result.OwnerClock
	expiredTx := &exactPaidOwnerClockCountingTxCandidateA26V1{Tx: transaction}
	expired, err := acquireExactPaidPostLockOwnerClockCandidateA26V1(ctx, expiredTx, expiredInput)
	if err != nil || expired.Projection.Decision != exactPaidPostLockContainmentRequiredCandidateA23V1 ||
		!expired.ClockAcquired || len(expiredTx.Queries) != 1 {
		t.Fatalf("candidate A26 did not contain a clock-expired authority: result=%+v queries=%v err=%v", expired, expiredTx.Queries, err)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_OWNER_CLOCK_A26_PG16_OK|1")
}

func TestExactPaidPostLockOwnerClockCandidateA26RemainsTestOnlyV1(t *testing.T) {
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
			for _, forbidden := range []string{exactPaidPostLockOwnerClockCandidateA26V1, "W2CPAY_EXACT_PAID_POST_LOCK_OWNER_CLOCK_A26_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A26 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
