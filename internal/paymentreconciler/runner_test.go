package paymentreconciler

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type repositoryStub struct {
	mu sync.Mutex

	calls  []string
	limits []int

	checkBoundary func(context.Context) error
	reconcile     func(context.Context, int) (BatchResult, error)
}

func (stub *repositoryStub) CheckBoundary(ctx context.Context) error {
	stub.record("boundary", 0)
	if stub.checkBoundary != nil {
		return stub.checkBoundary(ctx)
	}
	return nil
}

func (stub *repositoryStub) Reconcile(
	ctx context.Context,
	limit int,
) (BatchResult, error) {
	stub.record("reconcile", limit)
	if stub.reconcile != nil {
		return stub.reconcile(ctx, limit)
	}
	return BatchResult{}, nil
}

func (stub *repositoryStub) record(call string, limit int) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.calls = append(stub.calls, call)
	if limit != 0 {
		stub.limits = append(stub.limits, limit)
	}
}

func (stub *repositoryStub) snapshotCalls() ([]string, []int) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	return append([]string(nil), stub.calls...),
		append([]int(nil), stub.limits...)
}

func TestNewRunnerValidatesSchedulerCeilings(t *testing.T) {
	t.Parallel()

	validRepository := &repositoryStub{}
	valid := validRunnerOptions()
	tests := []struct {
		name       string
		repository Repository
		mutate     func(*RunnerOptions)
	}{
		{name: "nil repository"},
		{
			name:       "typed nil repository",
			repository: (*repositoryStub)(nil),
		},
		{
			name:       "short interval",
			repository: validRepository,
			mutate: func(options *RunnerOptions) {
				options.Interval = time.Second - time.Nanosecond
			},
		},
		{
			name:       "timeout exceeds interval",
			repository: validRepository,
			mutate: func(options *RunnerOptions) {
				options.RunTimeout = options.Interval + time.Millisecond
			},
		},
		{
			name:       "batch below minimum",
			repository: validRepository,
			mutate: func(options *RunnerOptions) {
				options.BatchSize = MinBatchSize - 1
			},
		},
		{
			name:       "batch above maximum",
			repository: validRepository,
			mutate: func(options *RunnerOptions) {
				options.BatchSize = MaxBatchSize + 1
			},
		},
		{
			name:       "backoff exceeds interval",
			repository: validRepository,
			mutate: func(options *RunnerOptions) {
				options.InitialBackoff = options.Interval + time.Millisecond
			},
		},
		{
			name:       "stale window too short",
			repository: validRepository,
			mutate: func(options *RunnerOptions) {
				options.StaleAfter =
					options.Interval + options.RunTimeout - time.Nanosecond
			},
		},
		{
			name:       "nil logger",
			repository: validRepository,
			mutate: func(options *RunnerOptions) {
				options.Logger = nil
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			options := valid
			if test.mutate != nil {
				test.mutate(&options)
			}
			if _, err := NewRunner(
				test.repository,
				options,
			); !errors.Is(err, ErrInvalidConfiguration) {
				t.Fatalf("NewRunner() error = %v", err)
			}
		})
	}
}

func TestRunCycleCallsOnlyBoundedAggregateOperation(t *testing.T) {
	t.Parallel()

	repository := &repositoryStub{
		reconcile: func(
			_ context.Context,
			limit int,
		) (BatchResult, error) {
			if limit != 17 {
				t.Fatalf("reconciliation limit = %d, want 17", limit)
			}
			return BatchResult{
				Examined:  7,
				Escalated: 2,
				Appended:  1,
				Skipped:   4,
			}, nil
		},
	}
	options := validRunnerOptions()
	options.BatchSize = 17
	runner, err := NewRunner(repository, options)
	if err != nil {
		t.Fatal(err)
	}
	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatalf("runCycle() error = %v", err)
	}
	if result.batch.Escalated != 2 || result.saturated {
		t.Fatalf("runCycle() result = %#v", result)
	}
	calls, limits := repository.snapshotCalls()
	if !reflect.DeepEqual(
		calls,
		[]string{"boundary", "reconcile"},
	) {
		t.Fatalf("calls = %#v", calls)
	}
	if !reflect.DeepEqual(limits, []int{17}) {
		t.Fatalf("limits = %#v", limits)
	}
}

func TestRunCycleRejectsImpossibleDatabaseCounters(t *testing.T) {
	t.Parallel()

	repository := &repositoryStub{
		reconcile: func(
			context.Context,
			int,
		) (BatchResult, error) {
			return BatchResult{
				Examined:  2,
				Escalated: 2,
				Appended:  1,
			}, nil
		},
	}
	runner, err := NewRunner(repository, validRunnerOptions())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.runCycle(
		context.Background(),
	); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("runCycle() error = %v", err)
	}
}

func TestRunRetriesDatabaseFailureAndRecordsSuccess(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	success := make(chan struct{})
	var successOnce sync.Once
	repository := &repositoryStub{
		checkBoundary: func(context.Context) error {
			if attempts.Add(1) <= 2 {
				return ErrDatabaseUnavailable
			}
			return nil
		},
		reconcile: func(
			context.Context,
			int,
		) (BatchResult, error) {
			successOnce.Do(func() { close(success) })
			return BatchResult{
				Examined:  3,
				Escalated: 1,
				Appended:  1,
				Skipped:   1,
			}, nil
		},
	}
	jitterMaximum := make(chan time.Duration, 2)
	options := validRunnerOptions()
	options.Jitter = func(maximum time.Duration) time.Duration {
		jitterMaximum <- maximum
		return 0
	}
	runner, err := NewRunner(repository, options)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- runner.Run(ctx)
	}()
	select {
	case <-success:
	case <-time.After(time.Second):
		t.Fatal("reconciler did not retry and succeed")
	}
	eventually(t, time.Second, func() bool {
		return !runner.Snapshot().LastSuccess.IsZero()
	})
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run() did not stop after cancellation")
	}

	for index, wantMaximum := range []time.Duration{
		options.InitialBackoff,
		options.InitialBackoff * 2,
	} {
		select {
		case maximum := <-jitterMaximum:
			if maximum != wantMaximum {
				t.Fatalf(
					"retry %d jitter maximum = %v, want %v",
					index+1,
					maximum,
					wantMaximum,
				)
			}
		default:
			t.Fatalf("retry %d did not apply backoff", index+1)
		}
	}
	snapshot := runner.Snapshot()
	if snapshot.ConsecutiveFailures != 0 ||
		snapshot.Batch.Escalated != 1 {
		t.Fatalf("Snapshot() = %#v", snapshot)
	}
	select {
	case <-runner.InitialDone():
	default:
		t.Fatal("initial-cycle signal was not closed")
	}
}

func TestRunStopsOnDatabaseContractFailure(t *testing.T) {
	t.Parallel()

	repository := &repositoryStub{
		reconcile: func(
			context.Context,
			int,
		) (BatchResult, error) {
			return BatchResult{}, ErrInvalidContract
		},
	}
	runner, err := NewRunner(repository, validRunnerOptions())
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Run(
		context.Background(),
	); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("Run() error = %v", err)
	}
	if runner.Snapshot().ConsecutiveFailures != 1 {
		t.Fatalf("Snapshot() = %#v", runner.Snapshot())
	}
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("unavailable contract became ready")
	}
}

func TestCheckRequiresFreshSuccessfulCycle(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 31, 0, 0, 0, 0, time.UTC)
	options := validRunnerOptions()
	options.Now = func() time.Time { return now }
	runner, err := NewRunner(&repositoryStub{}, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("Check() accepted missing successful cycle")
	}
	runner.recordSuccess(cycleResult{})
	if err := runner.Check(context.Background()); err != nil {
		t.Fatalf("fresh Check() error = %v", err)
	}
	now = now.Add(options.StaleAfter + time.Nanosecond)
	if err := runner.Check(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale Check() error = %v", err)
	}
}

func TestGoBoundaryHasNoPaymentDecisionInputs(t *testing.T) {
	t.Parallel()

	for _, structure := range []reflect.Type{
		reflect.TypeOf(BatchResult{}),
		reflect.TypeOf(RunnerOptions{}),
	} {
		for index := 0; index < structure.NumField(); index++ {
			assertNoDecisionTerm(
				t,
				structure.Name()+"."+structure.Field(index).Name,
			)
		}
	}

	repositoryType := reflect.TypeOf((*Repository)(nil)).Elem()
	for index := 0; index < repositoryType.NumMethod(); index++ {
		method := repositoryType.Method(index)
		for input := 0; input < method.Type.NumIn(); input++ {
			inputType := method.Type.In(input)
			if inputType != reflect.TypeOf((*context.Context)(nil)).Elem() &&
				inputType.Kind() != reflect.Int {
				t.Fatalf(
					"Repository.%s input %s crosses reconciler boundary",
					method.Name,
					inputType,
				)
			}
		}
	}
}

func assertNoDecisionTerm(t *testing.T, name string) {
	t.Helper()
	normalized := strings.ToLower(name)
	for _, forbidden := range []string{
		"fiat",
		"crypto",
		"currency",
		"pricing",
		"amount",
		"address",
		"invoice",
		"transaction",
		"txid",
		"allocation",
		"finalitystatus",
		"fulfillment",
		"notification",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("%s exposes forbidden decision term %q", name, forbidden)
		}
	}
}

func validRunnerOptions() RunnerOptions {
	return RunnerOptions{
		Interval:       5 * time.Second,
		RunTimeout:     4 * time.Second,
		BatchSize:      10,
		InitialBackoff: 100 * time.Millisecond,
		StaleAfter:     10 * time.Second,
		Logger: slog.New(slog.NewJSONHandler(
			io.Discard,
			nil,
		)),
	}
}

func eventually(
	t *testing.T,
	timeout time.Duration,
	condition func() bool,
) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition did not become true")
}
