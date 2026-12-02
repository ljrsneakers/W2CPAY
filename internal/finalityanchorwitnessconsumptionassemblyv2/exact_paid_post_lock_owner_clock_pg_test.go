package finalityanchorwitnessconsumptionassemblyv2

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestExactPaidPostLockOwnerClockQueryV1(t *testing.T) {
	if strings.Count(exactPaidPostLockOwnerClockQueryV1, "clock_timestamp()") != 1 ||
		strings.Contains(strings.ToLower(exactPaidPostLockOwnerClockQueryV1), "current_timestamp") {
		t.Fatal("production A26 must own exactly one database clock expression")
	}
	source, err := os.ReadFile("exact_paid_post_lock_owner_clock_pg.go")
	if err != nil {
		t.Fatal(err)
	}
	function := string(source)
	start := strings.Index(function, "func acquireExactPaidPostLockOwnerClockV1")
	if start < 0 {
		t.Fatal("production A26 entry is absent")
	}
	function = function[start:]
	if strings.Count(function, "exactPaidPostLockOwnerClockQueryV1") != 1 {
		t.Fatal("production A26 must execute the clock query exactly once")
	}
	for _, forbidden := range []string{"time.Now(", "time.Since(", "current_timestamp", "statement_timestamp", "transaction_timestamp", ".Commit(", ".Exec("} {
		if strings.Contains(function, forbidden) {
			t.Fatalf("production A26 contains forbidden mechanism %q", forbidden)
		}
	}
}

func TestExactPaidOwnerClockWithinValidityV1(t *testing.T) {
	clock := time.Date(2026, time.August, 25, 12, 0, 0, 123456000, time.UTC)
	bounds := exactPaidPostLockValidityBoundsV1{
		ManifestAFrom: clock, ManifestAUntil: clock.Add(time.Hour),
		ManifestBFrom: clock, ManifestBUntil: clock.Add(time.Hour),
		AttestationFrom: clock, AttestationUntil: clock.Add(time.Hour),
		RequestFrom: clock, RequestUntil: clock.Add(time.Hour),
		ComplianceFrom: clock, ComplianceUntil: clock.Add(time.Hour),
		ReservationFrom: clock, ReservationUntil: clock.Add(time.Hour),
	}
	if !exactPaidOwnerClockWithinValidityV1(clock, bounds) {
		t.Fatal("production A26 rejected inclusive validity start")
	}
	bounds.ReservationUntil = clock
	if exactPaidOwnerClockWithinValidityV1(clock, bounds) {
		t.Fatal("production A26 accepted exclusive validity end")
	}
}

func TestExactPaidPostLockOwnerClockContainmentHasNoClockV1(t *testing.T) {
	projection := exactPaidPostLockSourceProjectionV1{Decision: exactPaidPostLockContainmentRequiredV1}
	value := exactPaidPostLockOwnerClockResultV1{Projection: projection, RemainingOwnerSlots: exactPaidRemainingOwnerSlotsV1(false)}
	if err := validateExactPaidPostLockOwnerClockV1(value); err != nil || value.ClockAcquired || !value.OwnerClock.IsZero() {
		t.Fatalf("production A26 containment clock contract failed: %+v err=%v", value, err)
	}
}
