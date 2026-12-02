package process

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/w2cpay/w2c-crypto-pay/internal/worker/noncepurge"
)

type workerPurgerFunc func(
	context.Context,
	int,
) (noncepurge.Result, error)

func (function workerPurgerFunc) Purge(
	ctx context.Context,
	batchSize int,
) (noncepurge.Result, error) {
	return function(ctx, batchSize)
}

func TestRunWorkerLoopsWaitsForInitialPurgeBeforeHeartbeat(t *testing.T) {
	purgeStarted := make(chan struct{})
	releasePurge := make(chan struct{})
	var startOnce sync.Once
	runner := newProcessTestPurgeRunner(
		t,
		workerPurgerFunc(func(ctx context.Context, _ int) (noncepurge.Result, error) {
			startOnce.Do(func() { close(purgeStarted) })
			select {
			case <-releasePurge:
				return noncepurge.Result{Acquired: true}, nil
			case <-ctx.Done():
				return noncepurge.Result{}, ctx.Err()
			}
		}),
	)

	heartbeatCalled := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := runProcessTestWorkerLoops(
		ctx,
		runner,
		func(context.Context) error {
			select {
			case heartbeatCalled <- struct{}{}:
			default:
			}
			return nil
		},
	)

	waitForProcessTestSignal(t, purgeStarted, "initial purge start")
	select {
	case <-heartbeatCalled:
		t.Fatal("heartbeat ran before initial purge completed")
	default:
	}

	close(releasePurge)
	waitForProcessTestSignal(t, heartbeatCalled, "heartbeat after purge")
	cancel()
	waitForProcessTestResult(t, done, nil)
}

func TestRunWorkerLoopsPropagatesFatalPurgeFailure(t *testing.T) {
	runner := newProcessTestPurgeRunner(
		t,
		workerPurgerFunc(func(
			context.Context,
			int,
		) (noncepurge.Result, error) {
			return noncepurge.Result{}, &pgconn.PgError{
				Code:    "42883",
				Message: "purge function is missing",
			}
		}),
	)

	done := runProcessTestWorkerLoops(
		context.Background(),
		runner,
		func(context.Context) error { return nil },
	)
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "fatal") {
			t.Fatalf("fatal Worker result = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Worker did not stop after fatal purge failure")
	}
}

func TestRunWorkerLoopsCancelsInitialInFlightPurgeOnShutdown(t *testing.T) {
	purgeStarted := make(chan struct{})
	runner := newProcessTestPurgeRunner(
		t,
		workerPurgerFunc(func(
			ctx context.Context,
			_ int,
		) (noncepurge.Result, error) {
			close(purgeStarted)
			<-ctx.Done()
			return noncepurge.Result{}, ctx.Err()
		}),
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := runProcessTestWorkerLoops(
		ctx,
		runner,
		func(context.Context) error {
			return errors.New("heartbeat must not start")
		},
	)
	waitForProcessTestSignal(t, purgeStarted, "blocking purge")
	cancel()
	waitForProcessTestResult(t, done, nil)
}

func TestRunWorkerLoopsValidatesDependencies(t *testing.T) {
	logger := processTestLogger()
	if err := runWorkerLoops(
		nil,
		logger,
		nil,
		time.Second,
		time.Second,
		time.Second,
		nil,
	); err == nil {
		t.Fatal("expected missing context error")
	}
	if err := runWorkerLoops(
		context.Background(),
		logger,
		nil,
		time.Second,
		time.Second,
		time.Second,
		func(context.Context) error { return nil },
	); err == nil {
		t.Fatal("expected missing runner error")
	}
}

func TestCloseWorkerDatabaseIsBounded(t *testing.T) {
	release := make(chan struct{})
	err := closeWorkerDatabase(
		func() { <-release },
		10*time.Millisecond,
	)
	if err == nil || !strings.Contains(err.Error(), "close timeout") {
		t.Fatalf("bounded close error = %v", err)
	}
	close(release)

	if err := closeWorkerDatabase(func() {}, time.Second); err != nil {
		t.Fatalf("immediate close error = %v", err)
	}
}

func newProcessTestPurgeRunner(
	t *testing.T,
	purger noncepurge.Purger,
) *noncepurge.Runner {
	t.Helper()
	runner, err := noncepurge.NewRunner(
		purger,
		noncepurge.RunnerOptions{
			Interval:       time.Second,
			Timeout:        500 * time.Millisecond,
			BatchSize:      10,
			MaxBatches:     1,
			InitialBackoff: 10 * time.Millisecond,
			StaleAfter:     2 * time.Second,
			Logger:         processTestLogger(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func runProcessTestWorkerLoops(
	ctx context.Context,
	runner *noncepurge.Runner,
	check func(context.Context) error,
) <-chan error {
	done := make(chan error, 1)
	go func() {
		done <- runWorkerLoops(
			ctx,
			processTestLogger(),
			runner,
			10*time.Millisecond,
			50*time.Millisecond,
			500*time.Millisecond,
			check,
		)
	}()
	return done
}

func processTestLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func waitForProcessTestSignal(
	t *testing.T,
	signal <-chan struct{},
	description string,
) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for %s", description)
	}
}

func waitForProcessTestResult(
	t *testing.T,
	done <-chan error,
	want error,
) {
	t.Helper()
	select {
	case err := <-done:
		if !errors.Is(err, want) {
			t.Fatalf("Worker result = %v, want %v", err, want)
		}
	case <-time.After(time.Second):
		t.Fatal("Worker did not stop")
	}
}
