package migration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	migratedatabase "github.com/golang-migrate/migrate/v4/database"
)

func TestForwardGuardValidatesVersionAfterUnderlyingLock(t *testing.T) {
	underlying := &forwardGuardFakeDriver{
		version:       53,
		versionOnLock: 55,
	}
	guard := newForwardGuardDriver(underlying)
	if err := guard.setPolicy(releasePolicy(54)); err != nil {
		t.Fatal(err)
	}

	err := guard.Lock()
	if !errors.Is(err, ErrMigrationTargetBehindCurrent) {
		t.Fatalf("lock error = %v", err)
	}
	assertRejectedForwardGuard(t, underlying)
	if underlying.versionReads != 1 || underlying.versionReadBeforeLock {
		t.Fatalf(
			"version reads=%d before-lock=%t; validation was not under lock",
			underlying.versionReads,
			underlying.versionReadBeforeLock,
		)
	}
}

func TestForwardGuardRejectsLowerTargetAndUnlocks(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 55}
	guard := newForwardGuardDriver(underlying)
	if err := guard.setPolicy(releasePolicy(54)); err != nil {
		t.Fatal(err)
	}

	err := guard.Lock()
	if !errors.Is(err, ErrMigrationTargetBehindCurrent) {
		t.Fatalf("lock error = %v", err)
	}
	assertRejectedForwardGuard(t, underlying)
}

func TestForwardGuardRejectsDirtyStateAndUnlocks(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 54, dirty: true}
	guard := newForwardGuardDriver(underlying)
	if err := guard.setPolicy(candidatePolicy(55, 55)); err != nil {
		t.Fatal(err)
	}

	err := guard.Lock()
	if !errors.Is(err, ErrDirtyMigrationState) {
		t.Fatalf("lock error = %v", err)
	}
	assertRejectedForwardGuard(t, underlying)
}

func TestForwardGuardReleaseCeilingIsCheckedUnderLock(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 54}
	guard := newForwardGuardDriver(underlying)
	if err := guard.setPolicy(releasePolicy(55)); err != nil {
		t.Fatal(err)
	}

	err := guard.Lock()
	if !errors.Is(err, ErrMigrationTargetNotReleased) {
		t.Fatalf("lock error = %v", err)
	}
	assertRejectedForwardGuard(t, underlying)
}

func TestForwardGuardSuccessfulCandidateKeepsLockForMigrate(t *testing.T) {
	underlying := &forwardGuardFakeDriver{version: 54}
	guard := newForwardGuardDriver(underlying)
	if err := guard.setPolicy(candidatePolicy(55, 55)); err != nil {
		t.Fatal(err)
	}

	if err := guard.Lock(); err != nil {
		t.Fatalf("lock candidate: %v", err)
	}
	if !underlying.locked || underlying.unlockCalls != 0 {
		t.Fatalf(
			"successful validation locked=%t unlocks=%d",
			underlying.locked,
			underlying.unlockCalls,
		)
	}
	if err := guard.Unlock(); err != nil {
		t.Fatalf("unlock candidate: %v", err)
	}
	if underlying.locked || underlying.unlockCalls != 1 {
		t.Fatalf(
			"final locked=%t unlocks=%d",
			underlying.locked,
			underlying.unlockCalls,
		)
	}
}

func TestForwardGuardReturnsValidationAndUnlockErrors(t *testing.T) {
	unlockErr := errors.New("unlock failed")
	underlying := &forwardGuardFakeDriver{
		version:   55,
		unlockErr: unlockErr,
	}
	guard := newForwardGuardDriver(underlying)
	if err := guard.setPolicy(releasePolicy(54)); err != nil {
		t.Fatal(err)
	}

	err := guard.Lock()
	if !errors.Is(err, ErrMigrationTargetBehindCurrent) ||
		!errors.Is(err, unlockErr) {
		t.Fatalf("combined lock error = %v", err)
	}
	if underlying.setVersionCalls != 0 || underlying.unlockCalls != 1 {
		t.Fatalf(
			"set-version=%d unlocks=%d",
			underlying.setVersionCalls,
			underlying.unlockCalls,
		)
	}
}

func assertRejectedForwardGuard(
	t *testing.T,
	underlying *forwardGuardFakeDriver,
) {
	t.Helper()
	if underlying.locked || underlying.lockCalls != 1 ||
		underlying.unlockCalls != 1 || underlying.setVersionCalls != 0 {
		t.Fatalf(
			"locked=%t locks=%d unlocks=%d set-version=%d",
			underlying.locked,
			underlying.lockCalls,
			underlying.unlockCalls,
			underlying.setVersionCalls,
		)
	}
}

type forwardGuardFakeDriver struct {
	version               int
	versionOnLock         int
	dirty                 bool
	locked                bool
	lockCalls             int
	unlockCalls           int
	versionReads          int
	setVersionCalls       int
	closeCalls            int
	versionReadBeforeLock bool
	unlockErr             error
	closeErr              error
	openErr               error
	openResult            migratedatabase.Driver
	setVersionErrByDirty  map[bool]error
	events                *[]string
}

func (driver *forwardGuardFakeDriver) Open(
	string,
) (migratedatabase.Driver, error) {
	if driver.openErr != nil {
		return driver.openResult, driver.openErr
	}
	if driver.openResult != nil {
		return driver.openResult, nil
	}
	return driver, nil
}

func (driver *forwardGuardFakeDriver) Close() error {
	driver.closeCalls++
	return driver.closeErr
}

func (driver *forwardGuardFakeDriver) Lock() error {
	driver.record("lock")
	driver.lockCalls++
	driver.locked = true
	if driver.versionOnLock != 0 {
		driver.version = driver.versionOnLock
	}
	return nil
}

func (driver *forwardGuardFakeDriver) Unlock() error {
	driver.record("unlock")
	driver.unlockCalls++
	driver.locked = false
	return driver.unlockErr
}

func (driver *forwardGuardFakeDriver) migrationDriverControlSessionIdentity(
	ctx context.Context,
) (postgresControlSessionIdentity, error) {
	if ctx == nil || ctx.Err() != nil {
		if ctx != nil && ctx.Err() != nil {
			return postgresControlSessionIdentity{}, ctx.Err()
		}
		return postgresControlSessionIdentity{}, ErrPostgresControlSessionIdentity
	}
	if !driver.locked {
		return postgresControlSessionIdentity{}, ErrPostgresControlSessionIdentity
	}
	driver.record("identity")
	return validPostgresControlSessionIdentity(
		postgresControlSessionMigrationDriver,
		1002,
		16384,
		"w2cpay",
	), nil
}

func (driver *forwardGuardFakeDriver) schema56ProtectedMigrationDriverCapability(
	ctx context.Context,
) (*schema56ProtectedPostgresControlSessionCapability, error) {
	if ctx == nil || ctx.Err() != nil || !driver.locked {
		return nil, ErrSchema56ProtectedPostgresControlSession
	}
	driver.record("identity")
	return newForwardGuardFakeProtectedCapability(
		validPostgresControlSessionIdentity(
			postgresControlSessionMigrationDriver,
			1002,
			16384,
			"w2cpay",
		),
	)
}

func newForwardGuardFakeProtectedCapability(
	identity postgresControlSessionIdentity,
) (*schema56ProtectedPostgresControlSessionCapability, error) {
	attestation := schema56ProtectedPostgresControlSessionAttestation{
		Identity:                    identity,
		DefaultTransactionIsolation: "read committed",
		TransactionIsolation:        "read committed",
		SearchPath:                  "public",
		SynchronousCommit:           "on",
		DefaultTransactionReadOnly:  false,
		TransactionReadOnly:         false,
		IdleSessionTimeout:          "0",
		IdleInTransactionTimeout:    "0",
		MaxParallelWorkersPerGather: 0,
		AdvisoryLockHeld:            true,
	}
	var drainFn func(
		context.Context,
		[]any,
	) (schema56PostgresTargetBackendDrainObservation, error)
	if identity.Name == postgresControlSessionMigrationDriver {
		drainFn = func(
			context.Context,
			[]any,
		) (schema56PostgresTargetBackendDrainObservation, error) {
			return schema56PostgresTargetBackendDrainObservation{},
				ErrSchema56ProtectedPostgresControlSession
		}
	}
	capability, err := newSchema56ProtectedPostgresControlSessionCapability(
		identity,
		schema56ProtectedTestAdvisoryLockKey(identity.Name),
		true,
		func(ctx context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			error,
		) {
			if ctx == nil || ctx.Err() != nil {
				return schema56ProtectedPostgresControlSessionAttestation{},
					ErrSchema56ProtectedPostgresControlSession
			}
			return attestation, nil
		},
		drainFn,
		func() {},
	)
	if err != nil {
		return nil, err
	}
	if identity.Name == postgresControlSessionOuterOperationLock {
		capability.heldAttestationFn = func(ctx context.Context) (
			schema56ProtectedPostgresControlSessionAttestation,
			func(),
			error,
		) {
			if ctx == nil || ctx.Err() != nil {
				return schema56ProtectedPostgresControlSessionAttestation{}, nil,
					ErrSchema56ProtectedPostgresControlSession
			}
			return attestation, func() {}, nil
		}
	}
	return capability, nil
}

func (driver *forwardGuardFakeDriver) Run(io.Reader) error { return nil }

func (driver *forwardGuardFakeDriver) SetVersion(version int, dirty bool) error {
	driver.record(fmt.Sprintf("set-version:%d:%t", version, dirty))
	driver.setVersionCalls++
	if err := driver.setVersionErrByDirty[dirty]; err != nil {
		return err
	}
	driver.version = version
	driver.dirty = dirty
	return nil
}

func (driver *forwardGuardFakeDriver) Version() (int, bool, error) {
	driver.record("version")
	driver.versionReads++
	if !driver.locked {
		driver.versionReadBeforeLock = true
	}
	return driver.version, driver.dirty, nil
}

func (driver *forwardGuardFakeDriver) Drop() error { return nil }

func (driver *forwardGuardFakeDriver) record(event string) {
	if driver.events != nil {
		*driver.events = append(*driver.events, event)
	}
}
