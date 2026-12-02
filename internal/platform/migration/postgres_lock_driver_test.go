package migration

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	migratedatabase "github.com/golang-migrate/migrate/v4/database"
)

func TestBoundedPostgresLockDriverPollsAndUsesOnlyItsOwnLockMethods(
	t *testing.T,
) {
	t.Parallel()

	upstream := &boundedLockFakeDriver{}
	probes := 0
	driver := newBoundedPostgresLockDriver(
		upstream,
		func(context.Context) (bool, error) {
			probes++
			return probes >= 2, nil
		},
		func(context.Context) (bool, error) { return true, nil },
		200*time.Millisecond,
		time.Millisecond,
		func() error { return nil },
	)

	if err := driver.Lock(); err != nil {
		t.Fatalf("Lock() error = %v", err)
	}
	if probes != 2 {
		t.Fatalf("probe calls = %d, want 2", probes)
	}
	if upstream.lockCalls != 0 {
		t.Fatalf("upstream Lock calls = %d, want 0", upstream.lockCalls)
	}
	if err := driver.Unlock(); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}
	if upstream.unlockCalls != 0 {
		t.Fatalf("upstream Unlock calls = %d, want 0", upstream.unlockCalls)
	}
	if err := driver.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := driver.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if upstream.closeCalls != 1 {
		t.Fatalf("upstream Close calls = %d, want 1", upstream.closeCalls)
	}
}

func TestBoundedPostgresLockDriverTimeoutLeavesNoProbeInFlight(
	t *testing.T,
) {
	t.Parallel()

	upstream := &boundedLockFakeDriver{}
	probeReturned := make(chan struct{})
	driver := newBoundedPostgresLockDriver(
		upstream,
		func(ctx context.Context) (bool, error) {
			<-ctx.Done()
			close(probeReturned)
			return false, ctx.Err()
		},
		func(context.Context) (bool, error) { return true, nil },
		20*time.Millisecond,
		time.Millisecond,
		func() error { return nil },
	)

	started := time.Now()
	err := driver.Lock()
	if !errors.Is(err, ErrMigrationDriverLockTimeout) {
		t.Fatalf("Lock() error = %v, want lock timeout", err)
	}
	select {
	case <-probeReturned:
	default:
		t.Fatal("Lock returned before the in-flight probe completed")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Lock() elapsed = %v, want bounded return", elapsed)
	}
	if upstream.closeCalls != 1 {
		t.Fatalf("upstream Close calls = %d, want 1", upstream.closeCalls)
	}
	if err := driver.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if upstream.closeCalls != 1 {
		t.Fatalf("second close reached upstream: calls = %d", upstream.closeCalls)
	}
}

func TestBoundedPostgresLockDriverCleanTimeoutCanRetry(t *testing.T) {
	t.Parallel()

	upstream := &boundedLockFakeDriver{}
	acquire := false
	driver := newBoundedPostgresLockDriver(
		upstream,
		func(context.Context) (bool, error) { return acquire, nil },
		func(context.Context) (bool, error) { return true, nil },
		15*time.Millisecond,
		time.Millisecond,
		func() error { return nil },
	)

	if err := driver.Lock(); !errors.Is(err, ErrMigrationDriverLockTimeout) {
		t.Fatalf("first Lock() error = %v, want lock timeout", err)
	}
	if upstream.closeCalls != 0 {
		t.Fatalf("clean timeout closed upstream: calls = %d", upstream.closeCalls)
	}
	acquire = true
	if err := driver.Lock(); err != nil {
		t.Fatalf("retry Lock() error = %v", err)
	}
	if err := driver.Unlock(); err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}
}

func TestBoundedPostgresLockDriverFailsClosedOnAmbiguousUnlock(
	t *testing.T,
) {
	t.Parallel()

	upstream := &boundedLockFakeDriver{}
	driver := newBoundedPostgresLockDriver(
		upstream,
		func(context.Context) (bool, error) { return true, nil },
		func(context.Context) (bool, error) { return false, nil },
		100*time.Millisecond,
		time.Millisecond,
		func() error { return nil },
	)
	if err := driver.Lock(); err != nil {
		t.Fatalf("Lock() error = %v", err)
	}
	if err := driver.Unlock(); !errors.Is(err, ErrMigrationDriverLockLost) {
		t.Fatalf("Unlock() error = %v, want lock-lost error", err)
	}
	if upstream.closeCalls != 1 {
		t.Fatalf("upstream Close calls = %d, want 1", upstream.closeCalls)
	}
	if err := driver.Lock(); !errors.Is(err, ErrMigrationDriverClosed) {
		t.Fatalf("Lock after failed unlock = %v, want closed", err)
	}
}

func TestBoundedPostgresLockDriverClosesOwnedPoolAfterUpstream(t *testing.T) {
	t.Parallel()

	upstreamCloseErr := errors.New("upstream close failed")
	ownedPoolCloseErr := errors.New("owned pool close failed")
	closeOrder := make([]string, 0, 2)
	upstream := &boundedLockFakeDriver{
		closeErr: upstreamCloseErr,
		onClose: func() {
			closeOrder = append(closeOrder, "upstream")
		},
	}
	ownedPoolCloseCalls := 0
	driver := newBoundedPostgresLockDriver(
		upstream,
		func(context.Context) (bool, error) { return true, nil },
		func(context.Context) (bool, error) { return true, nil },
		100*time.Millisecond,
		time.Millisecond,
		func() error {
			ownedPoolCloseCalls++
			closeOrder = append(closeOrder, "owned_pool")
			return ownedPoolCloseErr
		},
	)

	err := driver.Close()
	if !errors.Is(err, upstreamCloseErr) ||
		!errors.Is(err, ownedPoolCloseErr) {
		t.Fatalf("Close() error = %v, want both close errors", err)
	}
	if len(closeOrder) != 2 || closeOrder[0] != "upstream" ||
		closeOrder[1] != "owned_pool" {
		t.Fatalf("close order = %v, want [upstream owned_pool]", closeOrder)
	}
	if ownedPoolCloseCalls != 1 {
		t.Fatalf("owned pool close calls = %d, want 1", ownedPoolCloseCalls)
	}
	if secondErr := driver.Close(); !errors.Is(secondErr, upstreamCloseErr) ||
		!errors.Is(secondErr, ownedPoolCloseErr) {
		t.Fatalf("second Close() error = %v, want retained close errors", secondErr)
	}
	if upstream.closeCalls != 1 || ownedPoolCloseCalls != 1 {
		t.Fatalf(
			"idempotent close calls = upstream:%d pool:%d, want 1 each",
			upstream.closeCalls,
			ownedPoolCloseCalls,
		)
	}
}

func TestBoundedPostgresLockDriverCloseHardCutsOffStuckUpstreamCall(
	t *testing.T,
) {
	t.Parallel()

	entered := make(chan struct{})
	release := make(chan struct{})
	upstream := &boundedLockFakeDriver{
		run: func(io.Reader) error {
			close(entered)
			<-release
			return nil
		},
	}
	driver := newBoundedPostgresLockDriver(
		upstream,
		func(context.Context) (bool, error) { return true, nil },
		func(context.Context) (bool, error) { return true, nil },
		20*time.Millisecond,
		time.Millisecond,
		func() error { return nil },
	)
	physical, peer := net.Pipe()
	driver.physicalConnection = physical
	defer peer.Close()
	runDone := make(chan error, 1)
	go func() {
		runDone <- driver.Run(strings.NewReader("SELECT 1"))
	}()
	<-entered

	started := time.Now()
	closeErr := driver.Close()
	if !errors.Is(closeErr, ErrSchema56ProtectedPostgresControlSession) {
		t.Fatalf("Close() error = %v, want protected-session failure", closeErr)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Close() elapsed = %v, want bounded hard cutoff", elapsed)
	}
	peerClosed := make(chan error, 1)
	go func() {
		buffer := make([]byte, 1)
		_, readErr := peer.Read(buffer)
		peerClosed <- readErr
	}()
	select {
	case readErr := <-peerClosed:
		if readErr == nil {
			t.Fatal("physical peer read unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("stuck upstream call did not trigger physical cutoff")
	}
	if !driver.terminal.Load() {
		t.Fatal("hard cutoff did not permanently close driver admission")
	}
	if err := driver.Lock(); !errors.Is(err, ErrMigrationDriverClosed) {
		t.Fatalf("Lock() after hard cutoff = %v, want closed", err)
	}
	close(release)
	if err := <-runDone; !errors.Is(err, ErrMigrationDriverClosed) {
		t.Fatalf("stuck Run() result = %v, want closed", err)
	}
}

func TestMigrationLibraryLockWatchdogCannotPreemptDriverLifecycle(t *testing.T) {
	t.Parallel()

	if migrationPostgresDriverLockWait <= 0 {
		t.Fatal("driver lock wait must be positive")
	}
	if migrationPostgresDriverLockPoll <= 0 ||
		migrationPostgresDriverLockPoll >= migrationPostgresDriverLockWait {
		t.Fatal("driver lock poll must be positive and shorter than wait")
	}
	if migrationLibraryLockWatchdog != time.Duration(1<<63-1) {
		t.Fatalf(
			"library watchdog = %v, want maximum duration so it cannot "+
				"preempt the driver lifecycle after the %v database wait",
			migrationLibraryLockWatchdog,
			migrationPostgresDriverLockWait,
		)
	}
}

func TestBoundedPostgresLockDriverAmbiguousUnlockDiscardsOwnedSession(
	t *testing.T,
) {
	databaseURL := os.Getenv("W2CPAY_TEST_MIGRATION_LOCK_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("isolated migration-lock PostgreSQL database is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	firstRaw, err := newBoundedPostgresMigrationDriver(
		ctx,
		databaseURL,
		"schema_migrations_ambiguous_lock",
	)
	if err != nil {
		t.Fatalf("open first bounded driver: %v", err)
	}
	first, ok := firstRaw.(*boundedPostgresLockDriver)
	if !ok {
		t.Fatalf("first driver = %T", firstRaw)
	}
	first.wait = 2 * time.Second
	first.poll = 10 * time.Millisecond
	defer func() {
		if closeErr := first.Close(); closeErr != nil {
			t.Errorf("close first bounded driver: %v", closeErr)
		}
	}()
	if err := first.Lock(); err != nil {
		t.Fatalf("lock first bounded driver: %v", err)
	}
	// Model an ambiguous server response without actually releasing the lock.
	// Unlock must physically discard the owned PostgreSQL session.
	first.unlock = func(context.Context) (bool, error) { return false, nil }
	if err := first.Unlock(); !errors.Is(err, ErrMigrationDriverLockLost) {
		t.Fatalf("ambiguous first unlock error = %v", err)
	}

	secondRaw, err := newBoundedPostgresMigrationDriver(
		ctx,
		databaseURL,
		"schema_migrations_ambiguous_lock",
	)
	if err != nil {
		t.Fatalf("open second bounded driver: %v", err)
	}
	second, ok := secondRaw.(*boundedPostgresLockDriver)
	if !ok {
		t.Fatalf("second driver = %T", secondRaw)
	}
	second.wait = 2 * time.Second
	second.poll = 10 * time.Millisecond
	defer func() {
		if closeErr := second.Close(); closeErr != nil {
			t.Errorf("close second bounded driver: %v", closeErr)
		}
	}()
	if err := second.Lock(); err != nil {
		t.Fatalf(
			"second driver could not acquire lock after ambiguous discard: %v",
			err,
		)
	}
	if err := second.Unlock(); err != nil {
		t.Fatalf("unlock second bounded driver: %v", err)
	}
}

func TestBoundedPostgresLockDriverHardCutoffPG16(t *testing.T) {
	const migrationsTable = "schema_migrations_hard_cutoff"
	databaseURL := os.Getenv("W2CPAY_TEST_MIGRATION_LOCK_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("isolated migration-lock PostgreSQL database is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	raw, err := newBoundedPostgresMigrationDriver(
		ctx,
		databaseURL,
		migrationsTable,
	)
	if err != nil {
		t.Fatalf("open bounded driver: %v", err)
	}
	driver, ok := raw.(*boundedPostgresLockDriver)
	if !ok {
		t.Fatalf("driver = %T", raw)
	}
	driver.wait = 500 * time.Millisecond
	driver.poll = 10 * time.Millisecond
	if err := driver.Lock(); err != nil {
		t.Fatalf("lock bounded driver: %v", err)
	}
	identity, err := driver.migrationDriverControlSessionIdentity(ctx)
	if err != nil {
		t.Fatalf("read migration session identity: %v", err)
	}
	admin, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatalf("open observer: %v", err)
	}
	defer admin.Close()
	cleaned := false
	defer func() {
		if cleaned {
			return
		}
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cleanupCancel()
		if _, cleanupErr := admin.ExecContext(
			cleanupCtx,
			`DROP TABLE IF EXISTS public.schema_migrations_hard_cutoff`,
		); cleanupErr != nil {
			t.Errorf("cleanup hard-cutoff migration table: %v", cleanupErr)
		}
	}()

	runDone := make(chan error, 1)
	go func() {
		runDone <- driver.Run(strings.NewReader("SELECT pg_catalog.pg_sleep(30)"))
	}()
	entered := false
	for attempt := 0; attempt < 100; attempt++ {
		var waiting bool
		if err := admin.QueryRowContext(
			ctx,
			`SELECT EXISTS (
				SELECT 1
				FROM pg_catalog.pg_stat_activity
				WHERE pid = $1
				  AND state = 'active'
				  AND query LIKE '%pg_sleep(30)%'
			)`,
			identity.PID,
		).Scan(&waiting); err != nil {
			t.Fatalf("observe stuck migration call: %v", err)
		}
		if waiting {
			entered = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !entered {
		t.Fatal("migration call did not enter pg_sleep")
	}

	started := time.Now()
	closeErr := driver.Close()
	if !errors.Is(closeErr, ErrSchema56ProtectedPostgresControlSession) {
		t.Fatalf("Close() error = %v, want hard-cutoff failure", closeErr)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("Close() elapsed = %v, want bounded hard cutoff", elapsed)
	}
	select {
	case runErr := <-runDone:
		if !errors.Is(runErr, ErrMigrationDriverClosed) {
			t.Fatalf("Run() error = %v, want closed", runErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("physical cutoff did not release stuck migration call")
	}

	disconnected := false
	for attempt := 0; attempt < 100; attempt++ {
		var exists bool
		if err := admin.QueryRowContext(
			ctx,
			`SELECT EXISTS (
				SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid = $1
			)`,
			identity.PID,
		).Scan(&exists); err != nil {
			t.Fatalf("observe physical disconnect: %v", err)
		}
		if !exists {
			disconnected = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !disconnected {
		t.Fatal("migration PostgreSQL backend survived hard cutoff")
	}
	if _, err := admin.ExecContext(
		ctx,
		`DROP TABLE public.schema_migrations_hard_cutoff`,
	); err != nil {
		t.Fatalf("drop hard-cutoff migration table: %v", err)
	}
	cleaned = true
	t.Log("SCHEMA56_POSTGRES_MIGRATION_DRIVER_PHYSICAL_CUTOFF_PG16_OK|1")
}

type boundedLockFakeDriver struct {
	lockCalls   int
	unlockCalls int
	closeCalls  int
	closeErr    error
	onClose     func()
	run         func(io.Reader) error
	version     int
	dirty       bool
	locked      bool
}

func (*boundedLockFakeDriver) Open(string) (migratedatabase.Driver, error) {
	return nil, errors.New("not implemented")
}

func (driver *boundedLockFakeDriver) Close() error {
	driver.closeCalls++
	if driver.onClose != nil {
		driver.onClose()
	}
	return driver.closeErr
}

func (driver *boundedLockFakeDriver) Lock() error {
	driver.lockCalls++
	driver.locked = true
	return nil
}

func (driver *boundedLockFakeDriver) Unlock() error {
	driver.unlockCalls++
	driver.locked = false
	return nil
}

func (driver *boundedLockFakeDriver) Run(migration io.Reader) error {
	if driver.run != nil {
		return driver.run(migration)
	}
	return nil
}

func (driver *boundedLockFakeDriver) SetVersion(version int, dirty bool) error {
	driver.version = version
	driver.dirty = dirty
	return nil
}

func (driver *boundedLockFakeDriver) Version() (int, bool, error) {
	return driver.version, driver.dirty, nil
}

func (*boundedLockFakeDriver) Drop() error { return nil }
