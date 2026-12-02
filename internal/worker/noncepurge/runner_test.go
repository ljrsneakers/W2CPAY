package noncepurge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type purgerFunc func(context.Context, int) (Result, error)

func (function purgerFunc) Purge(
	ctx context.Context,
	batchSize int,
) (Result, error) {
	return function(ctx, batchSize)
}

func TestRunnerAttemptsImmediatelyAndPublishesHealthySuccess(t *testing.T) {
	var calls atomic.Int32
	runner := newTestRunner(
		t,
		purgerFunc(func(_ context.Context, batchSize int) (Result, error) {
			if batchSize != 25 {
				t.Errorf("batch size = %d", batchSize)
			}
			calls.Add(1)
			return Result{
				Acquired:               true,
				APINoncesDeleted:       3,
				QuoteCandidatesDeleted: 4,
			}, nil
		}),
		testRunnerOptions(),
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := runTestRunner(runner, ctx)
	waitForSignal(t, runner.InitialDone(), "initial purge")

	if err := runner.Check(context.Background()); err != nil {
		t.Fatalf("health check failed: %v", err)
	}
	snapshot := runner.Snapshot()
	if calls.Load() != 1 ||
		snapshot.LastSuccess.IsZero() ||
		!snapshot.LastAcquired ||
		snapshot.LastAPINoncesDeleted != 3 ||
		snapshot.LastQuoteCandidatesDeleted != 4 ||
		snapshot.LastBatches != 1 ||
		snapshot.LastSaturated ||
		snapshot.ConsecutiveFailures != 0 {
		t.Fatalf("unexpected snapshot: %+v, calls=%d", snapshot, calls.Load())
	}

	cancel()
	waitForRunner(t, done)
}

func TestRunnerBoundsDrainWorkAndMarksSaturatedCycle(t *testing.T) {
	var calls atomic.Int32
	options := testRunnerOptions()
	options.Interval = time.Second
	options.Timeout = 200 * time.Millisecond
	options.BatchSize = 2
	options.MaxBatches = 3
	options.InitialBackoff = 500 * time.Millisecond
	options.StaleAfter = 3 * time.Second
	runner := newTestRunner(
		t,
		purgerFunc(func(context.Context, int) (Result, error) {
			calls.Add(1)
			return Result{
				Acquired:               true,
				APINoncesDeleted:       1,
				QuoteCandidatesDeleted: 2,
			}, nil
		}),
		options,
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := runTestRunner(runner, ctx)
	waitForSignal(t, runner.InitialDone(), "saturated purge cycle")
	snapshot := runner.Snapshot()
	if calls.Load() != 3 ||
		snapshot.LastAPINoncesDeleted != 3 ||
		snapshot.LastQuoteCandidatesDeleted != 6 ||
		snapshot.LastBatches != 3 ||
		!snapshot.LastSaturated {
		t.Fatalf("saturated snapshot = %+v, calls=%d", snapshot, calls.Load())
	}

	cancel()
	waitForRunner(t, done)
}

func TestRunnerAllowsPeerTakeoverBetweenBoundedBatches(t *testing.T) {
	var calls atomic.Int32
	options := testRunnerOptions()
	options.Interval = time.Second
	options.Timeout = 200 * time.Millisecond
	options.BatchSize = 2
	options.MaxBatches = 3
	options.InitialBackoff = 500 * time.Millisecond
	options.StaleAfter = 3 * time.Second
	runner := newTestRunner(
		t,
		purgerFunc(func(context.Context, int) (Result, error) {
			if calls.Add(1) == 1 {
				return Result{
					Acquired:               true,
					APINoncesDeleted:       2,
					QuoteCandidatesDeleted: 1,
				}, nil
			}
			return Result{Acquired: false}, nil
		}),
		options,
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := runTestRunner(runner, ctx)
	waitForSignal(t, runner.InitialDone(), "peer takeover purge cycle")
	snapshot := runner.Snapshot()
	if calls.Load() != 2 ||
		snapshot.LastAPINoncesDeleted != 2 ||
		snapshot.LastQuoteCandidatesDeleted != 1 ||
		snapshot.LastBatches != 1 ||
		snapshot.LastSaturated ||
		!snapshot.LastAcquired {
		t.Fatalf("peer takeover snapshot = %+v, calls=%d", snapshot, calls.Load())
	}

	cancel()
	waitForRunner(t, done)
}

func TestRunnerLogsSeparateRuntimeEvidenceDeletionCounts(t *testing.T) {
	var logOutput bytes.Buffer
	options := testRunnerOptions()
	options.Interval = time.Second
	options.StaleAfter = 2 * time.Second
	options.Logger = slog.New(slog.NewJSONHandler(&logOutput, nil))
	runner := newTestRunner(
		t,
		purgerFunc(func(context.Context, int) (Result, error) {
			return Result{
				Acquired:               true,
				APINoncesDeleted:       6,
				QuoteCandidatesDeleted: 9,
			}, nil
		}),
		options,
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := runTestRunner(runner, ctx)
	waitForSignal(t, runner.InitialDone(), "initial maintenance")
	cancel()
	waitForRunner(t, done)

	for _, evidence := range []string{
		`"msg":"expired runtime evidence maintenance completed"`,
		`"api_nonces_deleted_count":6`,
		`"quote_candidates_deleted_count":9`,
		`"batch_count":1`,
		`"saturated":false`,
	} {
		if !strings.Contains(logOutput.String(), evidence) {
			t.Fatalf(
				"maintenance log does not contain %s: %s",
				evidence,
				logOutput.String(),
			)
		}
	}
}

func TestRunnerRetriesFailureThenRecovers(t *testing.T) {
	var calls atomic.Int32
	recovered := make(chan struct{})
	options := testRunnerOptions()
	options.Interval = 100 * time.Millisecond
	options.InitialBackoff = 5 * time.Millisecond
	options.StaleAfter = 250 * time.Millisecond
	runner := newTestRunner(
		t,
		purgerFunc(func(context.Context, int) (Result, error) {
			if calls.Add(1) == 1 {
				return Result{}, errors.New("temporary database failure")
			}
			select {
			case <-recovered:
			default:
				close(recovered)
			}
			return Result{Acquired: true}, nil
		}),
		options,
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := runTestRunner(runner, ctx)
	waitForSignal(t, runner.InitialDone(), "initial failed purge")
	if runner.Snapshot().ConsecutiveFailures != 1 {
		t.Fatalf("snapshot after failure = %+v", runner.Snapshot())
	}
	waitForSignal(t, recovered, "recovered purge")
	waitForRunnerHealthy(t, runner)
	if runner.Snapshot().ConsecutiveFailures != 0 {
		t.Fatalf("snapshot after recovery = %+v", runner.Snapshot())
	}

	cancel()
	waitForRunner(t, done)
}

func TestRunnerTimesOutAttemptAndStopsPromptlyOnCancellation(t *testing.T) {
	timedOut := make(chan struct{})
	options := testRunnerOptions()
	options.Timeout = 10 * time.Millisecond
	runner := newTestRunner(
		t,
		purgerFunc(func(ctx context.Context, _ int) (Result, error) {
			<-ctx.Done()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				select {
				case <-timedOut:
				default:
					close(timedOut)
				}
			}
			return Result{}, ctx.Err()
		}),
		options,
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := runTestRunner(runner, ctx)
	waitForSignal(t, runner.InitialDone(), "timed out initial purge")
	waitForSignal(t, timedOut, "purge timeout")
	if runner.Snapshot().ConsecutiveFailures != 1 {
		t.Fatalf("timeout snapshot = %+v", runner.Snapshot())
	}

	cancel()
	waitForRunner(t, done)
}

func TestRunnerCancellationDoesNotRecordShutdownAsFailure(t *testing.T) {
	started := make(chan struct{})
	runner := newTestRunner(
		t,
		purgerFunc(func(ctx context.Context, _ int) (Result, error) {
			close(started)
			<-ctx.Done()
			return Result{}, ctx.Err()
		}),
		testRunnerOptions(),
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := runTestRunner(runner, ctx)
	waitForSignal(t, started, "blocking purge")
	cancel()
	waitForSignal(t, runner.InitialDone(), "canceled initial purge")
	waitForRunner(t, done)
	if runner.Snapshot().ConsecutiveFailures != 0 {
		t.Fatalf("shutdown recorded as failure: %+v", runner.Snapshot())
	}
}

func TestRunnerFailsFastOnDatabaseContractError(t *testing.T) {
	var logOutput bytes.Buffer
	options := testRunnerOptions()
	options.Logger = slog.New(slog.NewJSONHandler(&logOutput, nil))
	runner := newTestRunner(
		t,
		purgerFunc(func(context.Context, int) (Result, error) {
			return Result{}, &pgconn.PgError{
				Code:    "42501",
				Message: "worker runtime role required",
			}
		}),
		options,
	)

	done := runTestRunner(runner, context.Background())
	waitForSignal(t, runner.InitialDone(), "fatal purge")
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "fatal") {
			t.Fatalf("fatal runner error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop on fatal database contract error")
	}
	for _, evidence := range []string{
		`"failure_kind":"postgres"`,
		`"postgres_sqlstate":"42501"`,
		`"retryable":false`,
	} {
		if !strings.Contains(logOutput.String(), evidence) {
			t.Fatalf(
				"fatal log does not contain %s: %s",
				evidence,
				logOutput.String(),
			)
		}
	}
}

func TestRunnerDoesNotTreatPeerLockAsPurgeSuccess(t *testing.T) {
	var now atomic.Int64
	var calls atomic.Int32
	start := time.Unix(1_800_000_000, 0)
	now.Store(start.UnixNano())
	options := testRunnerOptions()
	options.Now = func() time.Time {
		return time.Unix(0, now.Load())
	}
	options.Interval = time.Second
	options.Timeout = 100 * time.Millisecond
	options.InitialBackoff = 10 * time.Millisecond
	options.StaleAfter = 2 * time.Second
	acquired := make(chan struct{})
	runner := newTestRunner(
		t,
		purgerFunc(func(context.Context, int) (Result, error) {
			if calls.Add(1) == 1 {
				return Result{Acquired: false}, nil
			}
			select {
			case <-acquired:
			default:
				close(acquired)
			}
			return Result{Acquired: true}, nil
		}),
		options,
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := runTestRunner(runner, ctx)
	waitForSignal(t, runner.InitialDone(), "passive purge")
	if err := runner.Check(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "not completed") {
		t.Fatalf("peer observation was treated as success: %v", err)
	}
	if runner.Snapshot().LastPeerObserved.IsZero() ||
		!runner.Snapshot().LastSuccess.IsZero() {
		t.Fatalf("peer observation snapshot = %+v", runner.Snapshot())
	}
	waitForSignal(t, acquired, "lock takeover")
	waitForRunnerHealthy(t, runner)

	now.Store(start.Add(3 * time.Second).UnixNano())
	if err := runner.Check(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale health error = %v", err)
	}

	cancel()
	waitForRunner(t, done)
}

func TestRunnerRejectsConcurrentOrRepeatedRun(t *testing.T) {
	started := make(chan struct{})
	runner := newTestRunner(
		t,
		purgerFunc(func(ctx context.Context, _ int) (Result, error) {
			select {
			case <-started:
			default:
				close(started)
			}
			<-ctx.Done()
			return Result{}, ctx.Err()
		}),
		testRunnerOptions(),
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := runTestRunner(runner, ctx)
	waitForSignal(t, started, "first runner")
	if err := runner.Run(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "single-use") {
		t.Fatalf("second Run error = %v", err)
	}
	cancel()
	waitForRunner(t, done)
	if err := runner.Run(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "single-use") {
		t.Fatalf("restarted Run error = %v", err)
	}
}

func TestNewRunnerRejectsInvalidDependenciesAndOptions(t *testing.T) {
	var typedNil *PostgresPurger
	if _, err := NewRunner(typedNil, testRunnerOptions()); err == nil {
		t.Fatal("expected typed nil purger error")
	}

	validPurger := purgerFunc(func(context.Context, int) (Result, error) {
		return Result{}, nil
	})
	testCases := []struct {
		name   string
		mutate func(*RunnerOptions)
	}{
		{"interval", func(options *RunnerOptions) { options.Interval = 0 }},
		{"timeout", func(options *RunnerOptions) { options.Timeout = 0 }},
		{"timeout exceeds interval", func(options *RunnerOptions) {
			options.Timeout = options.Interval + time.Nanosecond
		}},
		{"batch", func(options *RunnerOptions) { options.BatchSize = 0 }},
		{"max batches", func(options *RunnerOptions) { options.MaxBatches = 0 }},
		{"backoff", func(options *RunnerOptions) { options.InitialBackoff = 0 }},
		{"staleness", func(options *RunnerOptions) {
			options.StaleAfter = options.Interval
		}},
		{"logger", func(options *RunnerOptions) { options.Logger = nil }},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			options := testRunnerOptions()
			testCase.mutate(&options)
			if _, err := NewRunner(validPurger, options); err == nil {
				t.Fatal("expected runner option error")
			}
		})
	}
}

func testRunnerOptions() RunnerOptions {
	return RunnerOptions{
		Interval:       50 * time.Millisecond,
		Timeout:        20 * time.Millisecond,
		BatchSize:      25,
		MaxBatches:     1,
		InitialBackoff: 5 * time.Millisecond,
		StaleAfter:     100 * time.Millisecond,
		Now:            time.Now,
		Jitter: func(maximum time.Duration) time.Duration {
			return maximum
		},
		Logger: slog.New(
			slog.NewJSONHandler(io.Discard, nil),
		),
	}
}

func newTestRunner(
	t *testing.T,
	purger Purger,
	options RunnerOptions,
) *Runner {
	t.Helper()
	runner, err := NewRunner(purger, options)
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func runTestRunner(runner *Runner, ctx context.Context) <-chan error {
	done := make(chan error, 1)
	go func() {
		done <- runner.Run(ctx)
	}()
	return done
}

func waitForSignal(t *testing.T, signal <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for %s", description)
	}
}

func waitForRunner(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runner error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop after cancellation")
	}
}

func waitForRunnerHealthy(t *testing.T, runner *Runner) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		if err := runner.Check(context.Background()); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf(
				"runner did not become healthy: %+v",
				runner.Snapshot(),
			)
		}
		time.Sleep(time.Millisecond)
	}
}
