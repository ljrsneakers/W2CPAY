package migration

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4/database/postgres"
)

// TestRunnerUpToBoundedIntegration is opt-in because it requires an isolated,
// empty PostgreSQL database. The test deliberately leaves that database at
// clean V54 so callers can prove that later migration files were discoverable
// but not crossed by the release ceiling.
func TestRunnerUpToBoundedIntegration(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_UP_TARGET_INTEGRATION_DATABASE_URL")
	migrationsDir := os.Getenv("W2CPAY_UP_TARGET_INTEGRATION_MIGRATIONS_DIR")
	if databaseURL == "" || migrationsDir == "" {
		t.Skip("bounded migration integration database is not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runner, err := Open(ctx, databaseURL, migrationsDir)
	if err != nil {
		t.Fatalf("open migration runner: %v", err)
	}
	defer func() {
		if closeErr := runner.Close(); closeErr != nil {
			t.Errorf("close migration runner: %v", closeErr)
		}
	}()

	if err := runner.UpTo(54); err != nil {
		t.Fatalf("migrate through approved V54: %v", err)
	}
	assertMigrationVersion(t, runner, 54, false)

	if err := runner.UpTo(54); err != nil {
		t.Fatalf("repeat bounded migration: %v", err)
	}
	assertMigrationVersion(t, runner, 54, false)

	err = runner.UpTo(53)
	if !errors.Is(err, ErrMigrationTargetBehindCurrent) {
		t.Fatalf("backward target error = %v", err)
	}
	assertMigrationVersion(t, runner, 54, false)
}

// TestRunnerUpToConcurrentRawMarkerAdvance is opt-in and destructive to its
// isolated database. It models an old/raw golang-migrate process that owns the
// underlying PostgreSQL migration lock and advances the marker after the W2C
// operation starts. UpTo must recheck direction under that same driver lock,
// refuse, and never write a dirty/down marker.
func TestRunnerUpToConcurrentRawMarkerAdvance(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_UP_TARGET_RACE_INTEGRATION_DATABASE_URL")
	migrationsDir := os.Getenv("W2CPAY_UP_TARGET_INTEGRATION_MIGRATIONS_DIR")
	if databaseURL == "" || migrationsDir == "" {
		t.Skip("bounded migration race integration database is not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runner, err := Open(ctx, databaseURL, migrationsDir)
	if err != nil {
		t.Fatalf("open guarded migration runner: %v", err)
	}
	defer func() {
		if closeErr := runner.Close(); closeErr != nil {
			t.Errorf("close guarded migration runner: %v", closeErr)
		}
	}()
	if err := runner.UpTo(54); err != nil {
		t.Fatalf("establish clean V54: %v", err)
	}

	rawDB, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatalf("open raw migration database: %v", err)
	}
	rawDriver, err := postgres.WithInstance(rawDB, &postgres.Config{
		MigrationsTable: "schema_migrations",
	})
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("open raw migration driver: %v", err)
	}
	defer func() {
		if closeErr := rawDriver.Close(); closeErr != nil {
			t.Errorf("close raw migration driver: %v", closeErr)
		}
	}()
	if err := rawDriver.Lock(); err != nil {
		t.Fatalf("lock raw migration driver: %v", err)
	}
	locked := true
	defer func() {
		if locked {
			_ = rawDriver.Unlock()
		}
	}()

	result := make(chan error, 1)
	go func() {
		result <- runner.UpTo(54)
	}()

	// SetVersion is deliberately used only in this disposable regression
	// database to emulate a raw/old migrator completing V55 while it owns the
	// exact advisory lock used by golang-migrate.
	if err := rawDriver.SetVersion(55, false); err != nil {
		t.Fatalf("advance raw migration marker: %v", err)
	}
	if err := rawDriver.Unlock(); err != nil {
		t.Fatalf("unlock raw migration driver: %v", err)
	}
	locked = false

	select {
	case err := <-result:
		if !errors.Is(err, ErrMigrationTargetBehindCurrent) {
			t.Fatalf("guarded concurrent result = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("guarded runner did not finish after raw migration unlock")
	}

	version, dirty, err := rawDriver.Version()
	if err != nil {
		t.Fatalf("read raw migration state: %v", err)
	}
	if version != 55 || dirty {
		t.Fatalf("post-race marker = v%d dirty=%t; want v55 clean", version, dirty)
	}
}

// TestRunnerReleaseSchemaLeaseBlocksRawMigration is opt-in and destructive to
// its isolated database. It proves that rollback's long-lived lease retains
// golang-migrate's own PostgreSQL lock after publishing readiness, so even a
// raw migrator cannot advance the marker until the deployment releases it.
func TestRunnerReleaseSchemaLeaseBlocksRawMigration(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_RELEASE_SCHEMA_LEASE_INTEGRATION_DATABASE_URL")
	migrationsDir := os.Getenv("W2CPAY_UP_TARGET_INTEGRATION_MIGRATIONS_DIR")
	if databaseURL == "" || migrationsDir == "" {
		t.Skip("release schema lease integration database is not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runner, err := Open(ctx, databaseURL, migrationsDir)
	if err != nil {
		t.Fatalf("open lease migration runner: %v", err)
	}
	defer func() {
		if closeErr := runner.Close(); closeErr != nil {
			t.Errorf("close lease migration runner: %v", closeErr)
		}
	}()
	if err := runner.UpTo(54); err != nil {
		t.Fatalf("establish clean V54: %v", err)
	}

	rawDB, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatalf("open raw lease database: %v", err)
	}
	rawDriver, err := postgres.WithInstance(rawDB, &postgres.Config{
		MigrationsTable: "schema_migrations",
	})
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("open raw lease driver: %v", err)
	}
	defer func() {
		if closeErr := rawDriver.Close(); closeErr != nil {
			t.Errorf("close raw lease driver: %v", closeErr)
		}
	}()

	leaseCtx, releaseLease := context.WithCancel(context.Background())
	defer releaseLease()
	ready := make(chan struct{})
	leaseResult := make(chan error, 1)
	go func() {
		leaseResult <- runner.HoldReleaseSchemaLease(
			leaseCtx,
			54,
			func() error {
				close(ready)
				return nil
			},
		)
	}()
	select {
	case <-ready:
	case err := <-leaseResult:
		t.Fatalf("lease exited before readiness: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("release schema lease did not become ready")
	}

	rawLockResult := make(chan error, 1)
	go func() {
		rawLockResult <- rawDriver.Lock()
	}()
	select {
	case err := <-rawLockResult:
		t.Fatalf("raw migration lock escaped active release lease: %v", err)
	case <-time.After(750 * time.Millisecond):
		// Expected: the raw driver remains blocked on the same advisory lock.
	}

	releaseLease()
	select {
	case err := <-leaseResult:
		if err != nil {
			t.Fatalf("release schema lease result: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("release schema lease did not release")
	}
	select {
	case err := <-rawLockResult:
		if err != nil {
			t.Fatalf("raw migration lock after lease release: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("raw migration remained blocked after lease release")
	}
	if err := rawDriver.SetVersion(55, false); err != nil {
		t.Fatalf("advance raw marker after lease release: %v", err)
	}
	if err := rawDriver.Unlock(); err != nil {
		t.Fatalf("unlock raw driver after lease release: %v", err)
	}

	version, dirty, err := rawDriver.Version()
	if err != nil {
		t.Fatalf("read post-lease raw migration state: %v", err)
	}
	if version != 55 || dirty {
		t.Fatalf("post-lease marker = v%d dirty=%t; want v55 clean", version, dirty)
	}
}

func assertMigrationVersion(
	t *testing.T,
	runner *Runner,
	wantVersion uint,
	wantDirty bool,
) {
	t.Helper()
	version, dirty, err := runner.Version()
	if err != nil {
		t.Fatalf("read migration version: %v", err)
	}
	if version != wantVersion || dirty != wantDirty {
		t.Fatalf(
			"migration state = v%d dirty=%t; want v%d dirty=%t",
			version,
			dirty,
			wantVersion,
			wantDirty,
		)
	}
}
