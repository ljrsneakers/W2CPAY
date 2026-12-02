package paymentmatcher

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

	checkBoundary   func(context.Context) error
	processFinality func(
		context.Context,
		int,
	) (FinalityResult, error)
	processMatches func(
		context.Context,
		int,
	) (MatchResult, error)
}

func (stub *repositoryStub) CheckBoundary(ctx context.Context) error {
	stub.record("boundary", 0)
	if stub.checkBoundary != nil {
		return stub.checkBoundary(ctx)
	}
	return nil
}

func (stub *repositoryStub) ProcessFinality(
	ctx context.Context,
	limit int,
) (FinalityResult, error) {
	stub.record("finality", limit)
	if stub.processFinality != nil {
		return stub.processFinality(ctx, limit)
	}
	return FinalityResult{}, nil
}

func (stub *repositoryStub) ProcessMatches(
	ctx context.Context,
	limit int,
) (MatchResult, error) {
	stub.record("matches", limit)
	if stub.processMatches != nil {
		return stub.processMatches(ctx, limit)
	}
	return MatchResult{}, nil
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
		{
			name:       "nil repository",
			repository: nil,
		},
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

func TestRunCycleCallsOnlyBoundedAggregateOperations(t *testing.T) {
	t.Parallel()

	repository := &repositoryStub{
		processFinality: func(
			_ context.Context,
			limit int,
		) (FinalityResult, error) {
			if limit != 17 {
				t.Fatalf("finality limit = %d, want 17", limit)
			}
			return FinalityResult{
				Evaluated: 8,
				Satisfied: 5,
				Pending:   2,
				Conflict:  1,
			}, nil
		},
		processMatches: func(
			_ context.Context,
			limit int,
		) (MatchResult, error) {
			if limit != 17 {
				t.Fatalf("match limit = %d, want 17", limit)
			}
			return MatchResult{
				Scanned: 6,
				Matched: 4,
				Skipped: 2,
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
	if result.finality.Evaluated != 8 ||
		result.matches.Matched != 4 ||
		result.saturated {
		t.Fatalf("runCycle() result = %#v", result)
	}
	calls, limits := repository.snapshotCalls()
	if !reflect.DeepEqual(
		calls,
		[]string{"boundary", "finality", "matches"},
	) {
		t.Fatalf("calls = %#v", calls)
	}
	if !reflect.DeepEqual(limits, []int{17, 17}) {
		t.Fatalf("limits = %#v", limits)
	}
}

func TestRunCycleRejectsImpossibleDatabaseCounters(t *testing.T) {
	t.Parallel()

	repository := &repositoryStub{
		processFinality: func(
			context.Context,
			int,
		) (FinalityResult, error) {
			return FinalityResult{
				Evaluated: 2,
				Satisfied: 2,
				Pending:   1,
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
	calls, _ := repository.snapshotCalls()
	if !reflect.DeepEqual(calls, []string{"boundary", "finality"}) {
		t.Fatalf("calls after invalid result = %#v", calls)
	}
}

func TestRunCycleEnforcesContextTimeout(t *testing.T) {
	t.Parallel()

	repository := &repositoryStub{
		checkBoundary: func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		},
	}
	options := validRunnerOptions()
	options.RunTimeout = 100 * time.Millisecond
	runner, err := NewRunner(repository, options)
	if err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	if _, err := runner.runCycle(
		context.Background(),
	); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("runCycle() error = %v", err)
	}
	elapsed := time.Since(started)
	if elapsed < 50*time.Millisecond || elapsed > time.Second {
		t.Fatalf("runCycle() elapsed = %v", elapsed)
	}
}

func TestRunRetriesDatabaseFailureWithBackoffAndRecordsCounters(
	t *testing.T,
) {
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
		processFinality: func(
			context.Context,
			int,
		) (FinalityResult, error) {
			return FinalityResult{
				Evaluated: 3,
				Satisfied: 2,
				Pending:   1,
			}, nil
		},
		processMatches: func(
			context.Context,
			int,
		) (MatchResult, error) {
			successOnce.Do(func() {
				close(success)
			})
			return MatchResult{
				Scanned: 2,
				Matched: 1,
				Skipped: 1,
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
		t.Fatal("matcher did not retry and succeed")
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
			t.Fatalf(
				"retry %d did not apply jittered backoff",
				index+1,
			)
		}
	}
	snapshot := runner.Snapshot()
	if snapshot.ConsecutiveFailures != 0 ||
		snapshot.Finality.Satisfied != 2 ||
		snapshot.Matches.Matched != 1 {
		t.Fatalf("Snapshot() = %#v", snapshot)
	}
	select {
	case <-runner.InitialDone():
	default:
		t.Fatal("initial-cycle signal was not closed")
	}
}

func TestRunStopsOnContractFailure(t *testing.T) {
	t.Parallel()

	repository := &repositoryStub{
		checkBoundary: func(context.Context) error {
			return ErrInvalidContract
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
}

func TestRunnerIsSingleUse(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runner, err := NewRunner(
		&repositoryStub{},
		validRunnerOptions(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("first Run() error = %v", err)
	}
	if err := runner.Run(
		context.Background(),
	); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("second Run() error = %v", err)
	}
}

func TestCheckRequiresFreshSuccessfulCycle(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 7, 31, 0, 0, 0, 0, time.UTC)
	options := validRunnerOptions()
	options.Now = func() time.Time {
		return now
	}
	runner, err := NewRunner(&repositoryStub{}, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Check(
		context.Background(),
	); err == nil {
		t.Fatal("Check() accepted missing successful cycle")
	}
	runner.recordSuccess(cycleResult{})
	if err := runner.Check(context.Background()); err != nil {
		t.Fatalf("fresh Check() error = %v", err)
	}
	now = now.Add(options.StaleAfter + time.Nanosecond)
	if err := runner.Check(
		context.Background(),
	); err == nil ||
		!strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale Check() error = %v", err)
	}
}

func TestGoBoundaryHasNoPaymentDecisionInputs(t *testing.T) {
	t.Parallel()

	for _, structure := range []reflect.Type{
		reflect.TypeOf(FinalityResult{}),
		reflect.TypeOf(MatchResult{}),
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
					"Repository.%s input %s crosses matcher boundary",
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
		"matchmethod",
		"finalitystatus",
	} {
		if strings.Contains(normalized, forbidden) {
			t.Fatalf("%s contains decision term %q", name, forbidden)
		}
	}
}

func validRunnerOptions() RunnerOptions {
	return RunnerOptions{
		Interval:       time.Second,
		RunTimeout:     250 * time.Millisecond,
		BatchSize:      10,
		InitialBackoff: 100 * time.Millisecond,
		StaleAfter:     2 * time.Second,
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
