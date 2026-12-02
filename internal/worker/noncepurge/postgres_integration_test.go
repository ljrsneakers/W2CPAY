package noncepurge

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgresPurgerWorkerLoginAndAdvisoryLockIntegration(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_TEST_DATABASE_ADMIN_URL")
	workerURL := os.Getenv("W2CPAY_TEST_DATABASE_WORKER_URL")
	if adminURL == "" || workerURL == "" {
		t.Skip(
			"W2CPAY_TEST_DATABASE_ADMIN_URL and " +
				"W2CPAY_TEST_DATABASE_WORKER_URL are required",
		)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := openNoncePurgeIntegrationPool(t, ctx, adminURL)
	defer admin.Close()
	worker := openNoncePurgeIntegrationPool(t, ctx, workerURL)
	defer worker.Close()

	var sessionUser string
	if err := worker.QueryRow(ctx, `SELECT session_user`).Scan(&sessionUser); err != nil {
		t.Fatal(err)
	}
	if sessionUser != "w2cpay_worker_login" {
		t.Fatalf("Worker session user = %q", sessionUser)
	}

	purger, err := NewPostgresPurger(worker)
	if err != nil {
		t.Fatal(err)
	}
	first, err := purger.Purge(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Acquired ||
		first.APINoncesDeleted < 0 ||
		first.APINoncesDeleted > 1 ||
		first.QuoteCandidatesDeleted < 0 ||
		first.QuoteCandidatesDeleted > 1 {
		t.Fatalf("first purge result = %+v", first)
	}

	lockConnection, err := admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lockConnection.Release()
	if _, err := lockConnection.Exec(
		ctx,
		`SELECT pg_catalog.pg_advisory_lock($1::integer, $2::integer)`,
		advisoryLockNamespace,
		advisoryLockResource,
	); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cleanupCancel()
		_, _ = lockConnection.Exec(
			cleanupCtx,
			`SELECT pg_catalog.pg_advisory_unlock($1::integer, $2::integer)`,
			advisoryLockNamespace,
			advisoryLockResource,
		)
	}()

	passive, err := purger.Purge(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if passive != (Result{Acquired: false}) {
		t.Fatalf("contended purge result = %+v", passive)
	}

	runner, err := NewRunner(
		purger,
		RunnerOptions{
			Interval:       time.Second,
			Timeout:        250 * time.Millisecond,
			BatchSize:      1,
			MaxBatches:     1,
			InitialBackoff: 20 * time.Millisecond,
			StaleAfter:     2 * time.Second,
			Jitter: func(maximum time.Duration) time.Duration {
				return maximum
			},
			Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	runnerCtx, runnerCancel := context.WithCancel(ctx)
	runnerDone := make(chan error, 1)
	go func() {
		runnerDone <- runner.Run(runnerCtx)
	}()
	select {
	case <-runner.InitialDone():
	case <-time.After(time.Second):
		t.Fatal("runner did not finish its contended initial attempt")
	}
	if err := runner.Check(ctx); err == nil {
		t.Fatal("contended advisory lock was treated as purge success")
	}

	var unlocked bool
	if err := lockConnection.QueryRow(
		ctx,
		`SELECT pg_catalog.pg_advisory_unlock($1::integer, $2::integer)`,
		advisoryLockNamespace,
		advisoryLockResource,
	).Scan(&unlocked); err != nil {
		t.Fatal(err)
	}
	if !unlocked {
		t.Fatal("integration lock was not held")
	}

	healthDeadline := time.Now().Add(2 * time.Second)
	for {
		if err := runner.Check(ctx); err == nil {
			break
		}
		if time.Now().After(healthDeadline) {
			t.Fatalf(
				"runner did not acquire maintenance lock after release: %+v",
				runner.Snapshot(),
			)
		}
		time.Sleep(10 * time.Millisecond)
	}
	runnerCancel()
	select {
	case err := <-runnerDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop after integration cancellation")
	}

	assertServerTimeoutReleasesAdvisoryLock(t, ctx, admin, purger)
	assertNonceTableAccessDenied(t, ctx, worker)
}

func assertServerTimeoutReleasesAdvisoryLock(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	purger *PostgresPurger,
) {
	t.Helper()
	blocker, err := admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Release()
	blockingTx, err := blocker.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cleanupCancel()
		_ = blockingTx.Rollback(cleanupCtx)
	}()
	if _, err := blockingTx.Exec(
		ctx,
		`LOCK TABLE auth.api_nonces IN ACCESS EXCLUSIVE MODE`,
	); err != nil {
		t.Fatal(err)
	}

	timeoutCtx, timeoutCancel := context.WithTimeout(
		context.Background(),
		250*time.Millisecond,
	)
	startedAt := time.Now()
	_, purgeErr := purger.Purge(timeoutCtx, 1)
	timeoutCancel()
	if purgeErr == nil {
		t.Fatal("blocked purge did not time out")
	}
	if elapsed := time.Since(startedAt); elapsed > 2*time.Second {
		t.Fatalf("blocked purge exceeded timeout budget: %s", elapsed)
	}

	var acquiredAfterTimeout bool
	if err := blockingTx.QueryRow(
		ctx,
		`SELECT pg_catalog.pg_try_advisory_lock($1::integer, $2::integer)`,
		advisoryLockNamespace,
		advisoryLockResource,
	).Scan(&acquiredAfterTimeout); err != nil {
		t.Fatal(err)
	}
	if !acquiredAfterTimeout {
		t.Fatal("timed out purge retained its transaction advisory lock")
	}
	var unlocked bool
	if err := blockingTx.QueryRow(
		ctx,
		`SELECT pg_catalog.pg_advisory_unlock($1::integer, $2::integer)`,
		advisoryLockNamespace,
		advisoryLockResource,
	).Scan(&unlocked); err != nil {
		t.Fatal(err)
	}
	if !unlocked {
		t.Fatal("timeout verification session did not hold advisory lock")
	}
	if err := blockingTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	takeover, err := purger.Purge(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !takeover.Acquired {
		t.Fatalf("Worker could not take over after timeout: %+v", takeover)
	}
}

func openNoncePurgeIntegrationPool(
	t *testing.T,
	ctx context.Context,
	databaseURL string,
) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatal(err)
	}
	return pool
}

func assertNonceTableAccessDenied(
	t *testing.T,
	ctx context.Context,
	worker *pgxpool.Pool,
) {
	t.Helper()
	var count int64
	err := worker.QueryRow(
		ctx,
		`SELECT count(*) FROM auth.api_nonces`,
	).Scan(&count)
	assertInsufficientPrivilege(t, err, "direct Nonce SELECT")

	_, err = worker.Exec(
		ctx,
		`DELETE FROM auth.api_nonces WHERE false`,
	)
	assertInsufficientPrivilege(t, err, "direct Nonce DELETE")
}

func assertInsufficientPrivilege(
	t *testing.T,
	err error,
	operation string,
) {
	t.Helper()
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) ||
		postgresError.Code != "42501" {
		t.Fatalf("%s error = %v", operation, err)
	}
}
