package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"
	"time"
)

const exactPaidPostLockOwnerClockQueryV1 = `SELECT pg_catalog.clock_timestamp()`

var errExactPaidPostLockOwnerClockV1 = errors.New("exact-paid post-lock owner clock invariant")

type exactPaidPostLockOwnerClockResultV1 struct {
	Projection          exactPaidPostLockSourceProjectionV1
	OwnerClock          time.Time
	ClockAcquired       bool
	RemainingOwnerSlots []string
}

func exactPaidRemainingOwnerSlotsV1(clockAcquired bool) []string {
	values := make([]string, 0, len(exactPaidMissingOwnerSlotsV1))
	for _, slot := range exactPaidMissingOwnerSlotsV1 {
		if clockAcquired && slot == "owner_clock" {
			continue
		}
		values = append(values, slot)
	}
	return values
}

func exactPaidOwnerClockWithinValidityV1(clock time.Time, bounds exactPaidPostLockValidityBoundsV1) bool {
	return !clock.IsZero() &&
		!clock.Before(bounds.ManifestAFrom) && clock.Before(bounds.ManifestAUntil) &&
		!clock.Before(bounds.ManifestBFrom) && clock.Before(bounds.ManifestBUntil) &&
		!clock.Before(bounds.AttestationFrom) && clock.Before(bounds.AttestationUntil) &&
		!clock.Before(bounds.RequestFrom) && clock.Before(bounds.RequestUntil) &&
		!clock.Before(bounds.ComplianceFrom) && clock.Before(bounds.ComplianceUntil) &&
		!clock.Before(bounds.ReservationFrom) && clock.Before(bounds.ReservationUntil)
}

func validateExactPaidPostLockOwnerClockV1(value exactPaidPostLockOwnerClockResultV1) error {
	want := exactPaidRemainingOwnerSlotsV1(value.ClockAcquired)
	if len(value.RemainingOwnerSlots) != len(want) {
		return errExactPaidPostLockOwnerClockV1
	}
	for index := range want {
		if value.RemainingOwnerSlots[index] != want[index] {
			return errExactPaidPostLockOwnerClockV1
		}
	}
	if !value.ClockAcquired {
		if !value.OwnerClock.IsZero() || value.Projection.Decision == exactPaidPostLockFreshSourceEligibleV1 {
			return errExactPaidPostLockOwnerClockV1
		}
		return nil
	}
	if value.OwnerClock.IsZero() || value.OwnerClock.Location() != time.UTC || value.OwnerClock.Nanosecond()%1000 != 0 ||
		(value.Projection.Decision != exactPaidPostLockFreshSourceEligibleV1 && value.Projection.Decision != exactPaidPostLockContainmentRequiredV1) {
		return errExactPaidPostLockOwnerClockV1
	}
	within := exactPaidOwnerClockWithinValidityV1(value.OwnerClock, value.Projection.Validity)
	if within != (value.Projection.Decision == exactPaidPostLockFreshSourceEligibleV1) {
		return errExactPaidPostLockOwnerClockV1
	}
	return nil
}

// acquireExactPaidPostLockOwnerClockV1 executes the sole owner-clock query only
// for a fresh source projection. Pre-clock containment performs no query.
func acquireExactPaidPostLockOwnerClockV1(
	ctx context.Context,
	tx exactPaidLockedFactsPGTransactionV1,
	input exactPaidCompleteLockedFactsPGV1,
) (exactPaidPostLockOwnerClockResultV1, error) {
	if ctx == nil || tx == nil || ctx.Err() != nil {
		return exactPaidPostLockOwnerClockResultV1{}, errExactPaidPostLockOwnerClockV1
	}
	projection, err := projectExactPaidPostLockSourceV1(input)
	if err != nil {
		return exactPaidPostLockOwnerClockResultV1{}, errExactPaidPostLockOwnerClockV1
	}
	result := exactPaidPostLockOwnerClockResultV1{
		Projection: projection, RemainingOwnerSlots: exactPaidRemainingOwnerSlotsV1(false),
	}
	if projection.Decision != exactPaidPostLockFreshSourceEligibleV1 {
		if validateExactPaidPostLockOwnerClockV1(result) != nil {
			return exactPaidPostLockOwnerClockResultV1{}, errExactPaidPostLockOwnerClockV1
		}
		return result, nil
	}
	var ownerClock time.Time
	if err = tx.queryRowV1(ctx, exactPaidPostLockOwnerClockQueryV1).Scan(&ownerClock); err != nil {
		return exactPaidPostLockOwnerClockResultV1{}, err
	}
	result.OwnerClock = ownerClock.UTC()
	result.ClockAcquired = true
	result.RemainingOwnerSlots = exactPaidRemainingOwnerSlotsV1(true)
	if !exactPaidOwnerClockWithinValidityV1(result.OwnerClock, projection.Validity) {
		result.Projection.Decision = exactPaidPostLockContainmentRequiredV1
	}
	if validateExactPaidPostLockOwnerClockV1(result) != nil {
		return exactPaidPostLockOwnerClockResultV1{}, errExactPaidPostLockOwnerClockV1
	}
	return result, nil
}
