package migration

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestReleaseSchemaLeaseHoldsUnderlyingLockUntilCancellation(t *testing.T) {
	driver := &forwardGuardFakeDriver{version: 54}
	ctx, cancel := context.WithCancel(context.Background())
	ready := false
	err := holdReleaseSchemaLeaseUnderDriverLock(
		ctx,
		driver,
		54,
		func() error {
			if !driver.locked || driver.unlockCalls != 0 {
				t.Fatal("lease readiness published without the migration lock")
			}
			ready = true
			cancel()
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !ready || driver.locked || driver.lockCalls != 1 || driver.unlockCalls != 1 {
		t.Fatalf(
			"ready=%t locked=%t locks=%d unlocks=%d",
			ready,
			driver.locked,
			driver.lockCalls,
			driver.unlockCalls,
		)
	}
}

func TestReleaseSchemaLeaseRejectsMismatchBeforeReadiness(t *testing.T) {
	tests := []struct {
		name    string
		version int
		dirty   bool
	}{
		{name: "behind", version: 53},
		{name: "ahead", version: 55},
		{name: "dirty", version: 54, dirty: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			driver := &forwardGuardFakeDriver{
				version: test.version,
				dirty:   test.dirty,
			}
			called := false
			err := holdReleaseSchemaLeaseUnderDriverLock(
				context.Background(),
				driver,
				54,
				func() error {
					called = true
					return nil
				},
			)
			if !errors.Is(err, ErrReleaseSchemaLease) || called {
				t.Fatalf("error=%v ready-called=%t", err, called)
			}
			if driver.locked || driver.unlockCalls != 1 || driver.setVersionCalls != 0 {
				t.Fatalf(
					"locked=%t unlocks=%d set-version=%d",
					driver.locked,
					driver.unlockCalls,
					driver.setVersionCalls,
				)
			}
		})
	}
}

func TestReleaseSchemaLeaseRejectsWrongExpectedVersion(t *testing.T) {
	driver := &forwardGuardFakeDriver{version: 54}
	err := holdReleaseSchemaLeaseUnderDriverLock(
		context.Background(),
		driver,
		53,
		func() error { return nil },
	)
	if !errors.Is(err, ErrReleaseSchemaLease) || driver.lockCalls != 0 {
		t.Fatalf("error=%v locks=%d", err, driver.lockCalls)
	}
}

func TestReleaseSchemaLeaseFailsIfDedicatedSessionStopsSeeingCleanRelease(t *testing.T) {
	driver := &leaseHealthDriftDriver{
		forwardGuardFakeDriver: forwardGuardFakeDriver{version: 54},
	}
	ready := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- holdReleaseSchemaLeaseUnderDriverLock(
			context.Background(),
			driver,
			54,
			func() error {
				close(ready)
				return nil
			},
		)
	}()
	<-ready
	select {
	case err := <-result:
		if !errors.Is(err, ErrReleaseSchemaLease) {
			t.Fatalf("lease health error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("lease did not detect loss of its clean-release session invariant")
	}
	if driver.locked || driver.unlockCalls != 1 {
		t.Fatalf("locked=%t unlocks=%d", driver.locked, driver.unlockCalls)
	}
}

type leaseHealthDriftDriver struct {
	forwardGuardFakeDriver
	versionCalls atomic.Int32
}

func (driver *leaseHealthDriftDriver) Version() (int, bool, error) {
	if driver.versionCalls.Add(1) == 1 {
		return 54, false, nil
	}
	return 55, false, nil
}
