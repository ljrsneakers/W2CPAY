package migration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestV55OutboxBindingRepairDownPreflightPreservesCleanVersion(
	t *testing.T,
) {
	databaseURL := os.Getenv(
		"W2CPAY_TEST_V55_OUTBOX_REPAIR_DATABASE_URL",
	)
	if databaseURL == "" {
		t.Skip(
			"W2CPAY_TEST_V55_OUTBOX_REPAIR_DATABASE_URL is not configured",
		)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)
	defer cancel()
	runner, err := Open(
		ctx,
		databaseURL,
		filepath.Join("..", "..", "..", "migrations"),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := runner.Close(); closeErr != nil {
			t.Errorf("close migration runner: %v", closeErr)
		}
	})

	version, dirty, err := runner.Version()
	if err != nil {
		t.Fatal(err)
	}
	if version != 55 || dirty {
		t.Fatalf(
			"test requires clean-v55, got %d dirty=%t",
			version,
			dirty,
		)
	}

	if err := runner.Down(1); !errors.Is(
		err,
		ErrV55OutboxBindingRepairRollback,
	) {
		t.Fatalf(
			"Down(1) error = %v, want V55 irreversible refusal",
			err,
		)
	}

	version, dirty, err = runner.Version()
	if err != nil {
		t.Fatal(err)
	}
	if version != 55 || dirty {
		t.Fatalf(
			"V55 rollback refusal changed migration state to %d dirty=%t",
			version,
			dirty,
		)
	}
}

func TestV55ConcurrentDownSerializesBeforeIrreversibleBoundary(
	t *testing.T,
) {
	databaseURL := os.Getenv(
		"W2CPAY_TEST_V55_CONCURRENT_DOWN_DATABASE_URL",
	)
	migrationsDir := os.Getenv(
		"W2CPAY_TEST_V55_CONCURRENT_DOWN_MIGRATIONS_DIR",
	)
	if databaseURL == "" || migrationsDir == "" {
		t.Skip(
			"W2CPAY_TEST_V55_CONCURRENT_DOWN_DATABASE_URL and " +
				"W2CPAY_TEST_V55_CONCURRENT_DOWN_MIGRATIONS_DIR are not configured",
		)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		45*time.Second,
	)
	defer cancel()
	openRunner := func() *Runner {
		runner, err := Open(ctx, databaseURL, migrationsDir)
		if err != nil {
			t.Fatal(err)
		}
		return runner
	}

	observer := openRunner()
	t.Cleanup(func() {
		if closeErr := observer.Close(); closeErr != nil {
			t.Errorf("close observer migration runner: %v", closeErr)
		}
	})
	version, dirty, err := observer.Version()
	if err != nil {
		t.Fatal(err)
	}
	if version != 55 || dirty {
		t.Fatalf(
			"concurrent-down test requires clean-v55, got %d dirty=%t",
			version,
			dirty,
		)
	}
	if _, err := observer.database.ExecContext(
		ctx,
		`ALTER ROLE CURRENT_USER SET idle_in_transaction_session_timeout = '50ms'`,
	); err != nil {
		t.Fatalf("set concurrent-down idle timeout: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cleanupCancel()
		if _, resetErr := observer.database.ExecContext(
			cleanupCtx,
			`ALTER ROLE CURRENT_USER RESET idle_in_transaction_session_timeout`,
		); resetErr != nil {
			t.Errorf("reset concurrent-down idle timeout: %v", resetErr)
		}
	})
	// This disposable regression needs only a synthetic marker above V55 to
	// race two Down calls. Do not install a fake target preflight: doing so could
	// be mistaken for Schema56 acceptance evidence. The production Runner and
	// CLI both reject V56 while its compiled stopped-safe preflight is absent.
	rawDriver := observer.forwardDriver.Driver
	if err := rawDriver.Lock(); err != nil {
		t.Fatalf("lock test-only migration marker: %v", err)
	}
	if err := rawDriver.SetVersion(56, false); err != nil {
		_ = rawDriver.Unlock()
		t.Fatalf("set test-only clean v56 marker: %v", err)
	}
	if err := rawDriver.Unlock(); err != nil {
		t.Fatalf("unlock test-only migration marker: %v", err)
	}
	version, dirty, err = observer.Version()
	if err != nil {
		t.Fatal(err)
	}
	if version != 56 || dirty {
		t.Fatalf("test-only v56 setup got %d dirty=%t", version, dirty)
	}

	runnerA := openRunner()
	runnerB := openRunner()
	t.Cleanup(func() {
		if closeErr := runnerA.Close(); closeErr != nil {
			t.Errorf("close concurrent runner A: %v", closeErr)
		}
		if closeErr := runnerB.Close(); closeErr != nil {
			t.Errorf("close concurrent runner B: %v", closeErr)
		}
	})
	for name, runner := range map[string]*Runner{
		"A": runnerA,
		"B": runnerB,
	} {
		var idleTimeout string
		if err := runner.database.QueryRowContext(
			ctx,
			`SHOW idle_in_transaction_session_timeout`,
		).Scan(&idleTimeout); err != nil {
			t.Fatalf("read runner %s idle timeout: %v", name, err)
		}
		if idleTimeout != "50ms" {
			t.Fatalf(
				"runner %s idle timeout = %q, want 50ms",
				name,
				idleTimeout,
			)
		}
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	for _, runner := range []*Runner{runnerA, runnerB} {
		go func(candidate *Runner) {
			<-start
			results <- candidate.Down(1)
		}(runner)
	}
	close(start)

	successes := 0
	refusals := 0
	for range 2 {
		select {
		case result := <-results:
			switch {
			case result == nil:
				successes++
			case errors.Is(result, ErrV55OutboxBindingRepairRollback):
				refusals++
			default:
				t.Fatalf("unexpected concurrent Down(1) result: %v", result)
			}
		case <-ctx.Done():
			t.Fatalf("concurrent Down(1) timed out: %v", ctx.Err())
		}
	}
	if successes != 1 || refusals != 1 {
		t.Fatalf(
			"concurrent Down(1) got successes=%d refusals=%d, want 1/1",
			successes,
			refusals,
		)
	}

	version, dirty, err = observer.Version()
	if err != nil {
		t.Fatal(err)
	}
	if version != 55 || dirty {
		t.Fatalf(
			"serialized concurrent down left version=%d dirty=%t",
			version,
			dirty,
		)
	}
}
