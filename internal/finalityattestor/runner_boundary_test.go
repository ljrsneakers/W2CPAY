package finalityattestor

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewRunnerAppliesDefaultsAndRejectsUnsafeConfiguration(t *testing.T) {
	repository := &repositoryStub{}
	collector := collectorFunc(func(
		context.Context,
		Claim,
	) (Evidence, *Failure) {
		return Evidence{}, transientFailure("RPC_FAILURE")
	})
	base := RunnerOptions{
		Interval:   2 * time.Second,
		RunTimeout: time.Second,
		BatchSize:  4,
		Logger:     discardLogger(),
	}
	runner, err := NewRunner(repository, collector, base)
	if err != nil {
		t.Fatal(err)
	}
	if runner.options.MaxConcurrency != 4 ||
		!validUUID(runner.options.LeaseOwner) ||
		runner.options.Now == nil {
		t.Fatalf("unsafe or missing defaults: %+v", runner.options)
	}

	var nilRepository *repositoryStub
	var nilCollector collectorFunc
	tests := []struct {
		name       string
		repository Repository
		collector  Collector
		mutate     func(*RunnerOptions)
	}{
		{
			"nil repository",
			nil,
			collector,
			func(*RunnerOptions) {},
		},
		{
			"typed nil repository",
			nilRepository,
			collector,
			func(*RunnerOptions) {},
		},
		{
			"nil collector",
			repository,
			nil,
			func(*RunnerOptions) {},
		},
		{
			"typed nil collector",
			repository,
			nilCollector,
			func(*RunnerOptions) {},
		},
		{
			"interval too short",
			repository,
			collector,
			func(options *RunnerOptions) {
				options.Interval = time.Second - time.Nanosecond
			},
		},
		{
			"interval too long",
			repository,
			collector,
			func(options *RunnerOptions) {
				options.Interval = time.Minute + time.Nanosecond
			},
		},
		{
			"run timeout too short",
			repository,
			collector,
			func(options *RunnerOptions) {
				options.RunTimeout = time.Second - time.Nanosecond
			},
		},
		{
			"run timeout too long",
			repository,
			collector,
			func(options *RunnerOptions) {
				options.Interval = time.Minute
				options.RunTimeout = 30*time.Second + time.Nanosecond
			},
		},
		{
			"run timeout exceeds interval",
			repository,
			collector,
			func(options *RunnerOptions) {
				options.RunTimeout = 3 * time.Second
			},
		},
		{
			"zero batch",
			repository,
			collector,
			func(options *RunnerOptions) {
				options.BatchSize = 0
			},
		},
		{
			"large batch",
			repository,
			collector,
			func(options *RunnerOptions) {
				options.BatchSize = 101
			},
		},
		{
			"nil logger",
			repository,
			collector,
			func(options *RunnerOptions) {
				options.Logger = nil
			},
		},
		{
			"concurrency exceeds batch",
			repository,
			collector,
			func(options *RunnerOptions) {
				options.MaxConcurrency = options.BatchSize + 1
			},
		},
		{
			"concurrency hard cap",
			repository,
			collector,
			func(options *RunnerOptions) {
				options.BatchSize = 17
				options.MaxConcurrency = 17
			},
		},
		{
			"invalid lease owner",
			repository,
			collector,
			func(options *RunnerOptions) {
				options.LeaseOwner = "predictable"
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			options := base
			test.mutate(&options)
			if _, err := NewRunner(
				test.repository,
				test.collector,
				options,
			); !errors.Is(err, ErrInvalidConfiguration) {
				t.Fatalf("NewRunner() error = %v", err)
			}
		})
	}
}

func TestRunnerRunLifecycleSuccessCancellationAndSingleUse(t *testing.T) {
	runner := newTestRunner(
		t,
		&repositoryStub{},
		collectorFunc(func(
			context.Context,
			Claim,
		) (Evidence, *Failure) {
			return Evidence{}, transientFailure("RPC_FAILURE")
		}),
	)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		result <- runner.Run(ctx)
	}()
	select {
	case <-runner.InitialDone():
	case <-time.After(time.Second):
		t.Fatal("initial cycle did not finish")
	}
	if err := runner.Check(context.Background()); err == nil ||
		err.Error() !=
			"finality attestation has no successful provider observation" {
		t.Fatalf("successful empty cycle readiness error = %v", err)
	}
	snapshot := runner.Snapshot()
	if snapshot.LastAttempt.IsZero() ||
		snapshot.LastPollSuccess.IsZero() ||
		!snapshot.LastObservationSuccess.IsZero() ||
		snapshot.ProviderHealthy ||
		snapshot.ConsecutiveFailures != 0 ||
		snapshot.Claimed != 0 {
		t.Fatalf("unexpected successful snapshot: %+v", snapshot)
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Run() cancellation error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run() did not honor cancellation")
	}
	if err := runner.Run(context.Background()); err == nil ||
		err.Error() != "finality attestor runner is single-use" {
		t.Fatalf("second Run() error = %v", err)
	}
}

func TestRunnerRunFatalContractFailureAndInitialSignal(t *testing.T) {
	runner := newTestRunner(
		t,
		&repositoryStub{claimErr: ErrInvalidContract},
		collectorFunc(func(
			context.Context,
			Claim,
		) (Evidence, *Failure) {
			t.Fatal("collector called after claim contract violation")
			return Evidence{}, nil
		}),
	)
	err := runner.Run(context.Background())
	if !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("Run() error = %v", err)
	}
	select {
	case <-runner.InitialDone():
	default:
		t.Fatal("fatal initial cycle did not publish completion signal")
	}
	snapshot := runner.Snapshot()
	if snapshot.ConsecutiveFailures != 1 ||
		snapshot.LastFailureKind != "DATABASE_CONTRACT" ||
		!snapshot.LastPollSuccess.IsZero() ||
		!snapshot.LastObservationSuccess.IsZero() ||
		snapshot.ProviderHealthy {
		t.Fatalf("unexpected fatal snapshot: %+v", snapshot)
	}
}

func TestRunnerRunRecordsProviderOutageWithoutReadiness(t *testing.T) {
	claim := validClaim(t)
	repository := &repositoryStub{
		claims:   []Claim{claim},
		complete: completedProbeResult("DEGRADED", 1),
	}
	runner := newTestRunner(
		t,
		repository,
		collectorFunc(func(
			context.Context,
			Claim,
		) (Evidence, *Failure) {
			return Evidence{}, transientFailure("RPC_UNAVAILABLE")
		}),
	)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		result <- runner.Run(ctx)
	}()
	deadline := time.Now().Add(time.Second)
	for runner.Snapshot().LastFailureKind == "" &&
		time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	snapshot := runner.Snapshot()
	if snapshot.LastFailureKind != "PROVIDERS_UNAVAILABLE" ||
		snapshot.ConsecutiveFailures != 1 ||
		snapshot.LastPollSuccess.IsZero() ||
		!snapshot.LastObservationSuccess.IsZero() ||
		snapshot.LastProviderFailure.IsZero() ||
		snapshot.ProviderHealthy {
		t.Fatalf("provider outage published bad snapshot: %+v", snapshot)
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Run() cancellation error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run() did not stop")
	}
}

func TestRunnerCheckRejectsEveryUnhealthySnapshot(t *testing.T) {
	var nilRunner *Runner
	if err := nilRunner.Check(context.Background()); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("nil Check() error = %v", err)
	}
	runner := newTestRunner(
		t,
		&repositoryStub{},
		collectorFunc(func(
			context.Context,
			Claim,
		) (Evidence, *Failure) {
			return Evidence{}, nil
		}),
	)
	if err := runner.Check(nil); !errors.Is(
		err,
		ErrInvalidConfiguration,
	) {
		t.Fatalf("Check(nil) error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runner.Check(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Check(cancelled) error = %v", err)
	}
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("never-successful runner is ready")
	}

	runner.snapshot.LastPollSuccess = fixtureNow.Add(time.Second)
	if err := runner.Check(context.Background()); err == nil ||
		err.Error() !=
			"finality attestation poll success time is in the future" {
		t.Fatalf("future success Check() error = %v", err)
	}
	runner.snapshot.LastPollSuccess = fixtureNow.Add(
		-(2*runner.options.Interval +
			runner.options.RunTimeout +
			time.Nanosecond),
	)
	if err := runner.Check(context.Background()); err == nil ||
		err.Error() != "finality attestation claim poll is stale" {
		t.Fatalf("stale success Check() error = %v", err)
	}
	runner.snapshot.LastPollSuccess = fixtureNow
	if err := runner.Check(context.Background()); err == nil ||
		err.Error() !=
			"finality attestation has no successful provider observation" {
		t.Fatalf("missing observation Check() error = %v", err)
	}
	runner.snapshot.LastObservationSuccess = fixtureNow.Add(time.Second)
	runner.snapshot.ProviderHealthy = true
	if err := runner.Check(context.Background()); err == nil ||
		err.Error() !=
			"finality attestation observation success time is in the future" {
		t.Fatalf("future observation Check() error = %v", err)
	}
	runner.snapshot.LastObservationSuccess = fixtureNow.Add(
		-(2*runner.options.Interval +
			runner.options.RunTimeout +
			time.Nanosecond),
	)
	if err := runner.Check(context.Background()); err == nil ||
		err.Error() !=
			"finality attestation provider observation is stale" {
		t.Fatalf("stale observation Check() error = %v", err)
	}
	runner.snapshot.LastObservationSuccess = fixtureNow
	runner.snapshot.LastProviderFailure = fixtureNow.Add(time.Second)
	if err := runner.Check(context.Background()); err == nil ||
		err.Error() !=
			"finality attestation provider failure time is in the future" {
		t.Fatalf("future provider failure Check() error = %v", err)
	}
	runner.snapshot.LastProviderFailure = fixtureNow
	runner.snapshot.ProviderHealthy = false
	if err := runner.Check(context.Background()); err == nil ||
		err.Error() !=
			"finality attestation provider has not recovered" {
		t.Fatalf("unrecovered provider Check() error = %v", err)
	}
	runner.snapshot.ProviderHealthy = true
	if err := runner.Check(context.Background()); err != nil {
		t.Fatalf("fresh success Check() error = %v", err)
	}
}

func TestRunnerProviderFailureSurvivesEmptyPollUntilObservationRecovery(
	t *testing.T,
) {
	runner := newTestRunner(
		t,
		&repositoryStub{},
		collectorFunc(func(
			context.Context,
			Claim,
		) (Evidence, *Failure) {
			return Evidence{}, nil
		}),
	)

	runner.recordCycle(
		cycleResult{polled: true, ingested: 1},
		nil,
	)
	if err := runner.Check(context.Background()); err != nil {
		t.Fatalf("initial observation readiness error = %v", err)
	}

	runner.recordCycle(
		cycleResult{
			polled:           true,
			claimed:          1,
			providerFailures: 1,
		},
		ErrProvidersUnavailable,
	)
	if err := runner.Check(context.Background()); err == nil ||
		err.Error() !=
			"finality attestation provider has not recovered" {
		t.Fatalf("provider failure readiness error = %v", err)
	}

	runner.recordCycle(cycleResult{polled: true}, nil)
	snapshot := runner.Snapshot()
	if snapshot.ProviderHealthy ||
		snapshot.LastProviderFailure.IsZero() ||
		snapshot.LastObservationSuccess.IsZero() {
		t.Fatalf("empty poll reset provider health: %+v", snapshot)
	}
	if err := runner.Check(context.Background()); err == nil ||
		err.Error() !=
			"finality attestation provider has not recovered" {
		t.Fatalf("empty poll readiness error = %v", err)
	}

	runner.recordCycle(
		cycleResult{polled: true, replayed: 1},
		nil,
	)
	if err := runner.Check(context.Background()); err != nil {
		t.Fatalf("observation recovery readiness error = %v", err)
	}
}

func TestRunnerBoundsCollectorConcurrency(t *testing.T) {
	claim := validClaim(t)
	evidence := validEvidence(t, claim)
	repository := &repositoryStub{
		claims:       []Claim{claim, claim, claim, claim},
		ingestResult: IngestResult{Status: "INGESTED"},
		complete:     completedProbeResult("HEALTHY", 0),
	}
	started := make(chan struct{}, 4)
	release := make(chan struct{}, 4)
	var current atomic.Int32
	var maximum atomic.Int32
	collector := collectorFunc(func(
		context.Context,
		Claim,
	) (Evidence, *Failure) {
		active := current.Add(1)
		for {
			seen := maximum.Load()
			if active <= seen || maximum.CompareAndSwap(seen, active) {
				break
			}
		}
		started <- struct{}{}
		<-release
		current.Add(-1)
		return evidence, nil
	})
	runner := newTestRunner(t, repository, collector)
	resultChannel := make(chan struct {
		result cycleResult
		err    error
	}, 1)
	go func() {
		result, err := runner.runCycle(context.Background())
		resultChannel <- struct {
			result cycleResult
			err    error
		}{result, err}
	}()

	for index := 0; index < 2; index++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("initial workers did not start")
		}
	}
	select {
	case <-started:
		t.Fatal("collector exceeded configured concurrency")
	case <-time.After(20 * time.Millisecond):
	}
	release <- struct{}{}
	release <- struct{}{}
	for index := 0; index < 2; index++ {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("queued workers did not start")
		}
	}
	release <- struct{}{}
	release <- struct{}{}
	select {
	case completed := <-resultChannel:
		if completed.err != nil ||
			completed.result.ingested != 4 {
			t.Fatalf(
				"runCycle() = %+v, %v",
				completed.result,
				completed.err,
			)
		}
	case <-time.After(time.Second):
		t.Fatal("concurrent cycle did not finish")
	}
	if maximum.Load() != 2 {
		t.Fatalf("maximum concurrency = %d, want 2", maximum.Load())
	}
}

func TestRunnerCollectorPanicAndInvalidContractsFailClosed(t *testing.T) {
	claim := validClaim(t)
	tests := []struct {
		name      string
		collector Collector
		wantCode  string
	}{
		{
			"panic",
			collectorFunc(func(
				context.Context,
				Claim,
			) (Evidence, *Failure) {
				panic("provider parser panic")
			}),
			"COLLECTOR_PANIC",
		},
		{
			"invalid failure",
			collectorFunc(func(
				context.Context,
				Claim,
			) (Evidence, *Failure) {
				return Evidence{}, &Failure{
					Outcome: OutcomeSuccess,
					Code:    "NOT_A_FAILURE",
				}
			}),
			"COLLECTOR_CONTRACT",
		},
		{
			"invalid evidence",
			collectorFunc(func(
				context.Context,
				Claim,
			) (Evidence, *Failure) {
				return Evidence{}, nil
			}),
			"INVALID_EVIDENCE",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := &repositoryStub{
				claims:   []Claim{claim},
				complete: completedProbeResult("DEGRADED", 1),
			}
			runner := newTestRunner(
				t,
				repository,
				test.collector,
			)
			result, err := runner.runCycle(context.Background())
			if !errors.Is(err, ErrProvidersUnavailable) ||
				result.providerFailures != 1 {
				t.Fatalf("runCycle() = %+v, %v", result, err)
			}
			repository.mu.Lock()
			defer repository.mu.Unlock()
			if len(repository.completions) != 1 ||
				repository.completions[0].ErrorCode == nil ||
				*repository.completions[0].ErrorCode != test.wantCode ||
				repository.ingestCalls != 0 {
				t.Fatalf(
					"fail-closed completion = %+v, ingest=%d",
					repository.completions,
					repository.ingestCalls,
				)
			}
		})
	}
}

func TestRunnerHonorsLeaseAndParentDeadlinesBeforeRPC(t *testing.T) {
	claim := validClaim(t)
	calls := atomic.Int32{}
	collector := collectorFunc(func(
		context.Context,
		Claim,
	) (Evidence, *Failure) {
		calls.Add(1)
		return Evidence{}, nil
	})
	runner := newTestRunner(t, &repositoryStub{}, collector)

	expired := claim
	expired.LeaseExpiresAt = fixtureNow
	result := runner.processClaim(context.Background(), expired)
	if !result.stale || result.err != nil {
		t.Fatalf("expired lease result = %+v", result)
	}
	noReserve := claim
	noReserve.LeaseExpiresAt = fixtureNow.Add(completionReserve)
	result = runner.processClaim(context.Background(), noReserve)
	if !result.stale || result.err != nil {
		t.Fatalf("lease without completion reserve = %+v", result)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	result = runner.processClaim(ctx, claim)
	if !errors.Is(result.err, context.DeadlineExceeded) {
		t.Fatalf("short parent deadline result = %+v", result)
	}
	if calls.Load() != 0 {
		t.Fatalf("collector called %d times after deadline fence", calls.Load())
	}
}

func TestRunnerHandlesRepositoryStatusMatrix(t *testing.T) {
	claim := validClaim(t)
	evidence := validEvidence(t, claim)
	databaseErr := errors.New("database down")
	tests := []struct {
		name           string
		ingestResult   IngestResult
		ingestErr      error
		completeResult CompleteResult
		completeErr    error
		want           claimResult
		wantErr        error
	}{
		{
			name:         "replayed",
			ingestResult: IngestResult{Status: "REPLAYED"},
			completeResult: completedProbeResult(
				"HEALTHY",
				0,
			),
			want: claimResult{replayed: true},
		},
		{
			name:         "success stale completion",
			ingestResult: IngestResult{Status: "INGESTED"},
			completeResult: CompleteResult{
				Status: "STALE_CONFIG",
			},
			want: claimResult{stale: true},
		},
		{
			name:         "success invalid completion",
			ingestResult: IngestResult{Status: "INGESTED"},
			completeResult: CompleteResult{
				Status: "MISSING_ATTESTATION",
			},
			wantErr: ErrInvalidContract,
		},
		{
			name:         "success completion error",
			ingestResult: IngestResult{Status: "INGESTED"},
			completeErr:  databaseErr,
			wantErr:      databaseErr,
		},
		{
			name:         "ingest stale identity",
			ingestResult: IngestResult{Status: "STALE_IDENTITY"},
			want:         claimResult{stale: true},
		},
		{
			name:         "ingest stale config",
			ingestResult: IngestResult{Status: "STALE_CONFIG"},
			want:         claimResult{stale: true},
		},
		{
			name:         "ingest stale lease",
			ingestResult: IngestResult{Status: "STALE_LEASE"},
			want:         claimResult{stale: true},
		},
		{
			name:         "stale observation",
			ingestResult: IngestResult{Status: "STALE_OBSERVATION"},
			completeResult: completedProbeResult(
				"DEGRADED",
				1,
			),
			want: claimResult{providerFailed: true},
		},
		{
			name:         "invalid argument",
			ingestResult: IngestResult{Status: "INVALID_ARGUMENT"},
			wantErr:      ErrInvalidContract,
		},
		{
			name:         "not found",
			ingestResult: IngestResult{Status: "NOT_FOUND"},
			wantErr:      ErrInvalidContract,
		},
		{
			name:         "unknown ingest result",
			ingestResult: IngestResult{Status: "SURPRISE"},
			wantErr:      ErrInvalidContract,
		},
		{
			name:      "ingest error",
			ingestErr: databaseErr,
			wantErr:   databaseErr,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := &repositoryStub{
				ingestResult: test.ingestResult,
				ingestErr:    test.ingestErr,
				complete:     test.completeResult,
				completeErr:  test.completeErr,
			}
			runner := newTestRunner(
				t,
				repository,
				collectorFunc(func(
					context.Context,
					Claim,
				) (Evidence, *Failure) {
					return evidence, nil
				}),
			)
			result := runner.processClaim(
				context.Background(),
				claim,
			)
			if !errors.Is(result.err, test.wantErr) ||
				result.ingested != test.want.ingested ||
				result.replayed != test.want.replayed ||
				result.providerFailed != test.want.providerFailed ||
				result.stale != test.want.stale {
				t.Fatalf(
					"processClaim() = %+v; want %+v err %v",
					result,
					test.want,
					test.wantErr,
				)
			}
		})
	}
}

func TestRunnerCompleteFailureStatusMatrix(t *testing.T) {
	claim := validClaim(t)
	databaseErr := errors.New("database down")
	tests := []struct {
		name        string
		complete    CompleteResult
		completeErr error
		want        claimResult
		wantErr     error
	}{
		{
			"completed",
			completedProbeResult("DEGRADED", 1),
			nil,
			claimResult{providerFailed: true},
			nil,
		},
		{
			"stale identity",
			CompleteResult{Status: "STALE_IDENTITY"},
			nil,
			claimResult{providerFailed: true, stale: true},
			nil,
		},
		{
			"stale config",
			CompleteResult{Status: "STALE_CONFIG"},
			nil,
			claimResult{providerFailed: true, stale: true},
			nil,
		},
		{
			"stale lease",
			CompleteResult{Status: "STALE_LEASE"},
			nil,
			claimResult{providerFailed: true, stale: true},
			nil,
		},
		{
			"invalid result",
			CompleteResult{Status: "INVALID_ARGUMENT"},
			nil,
			claimResult{providerFailed: true},
			ErrInvalidContract,
		},
		{
			"database error",
			CompleteResult{},
			databaseErr,
			claimResult{providerFailed: true},
			databaseErr,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := &repositoryStub{
				complete:    test.complete,
				completeErr: test.completeErr,
			}
			runner := newTestRunner(
				t,
				repository,
				collectorFunc(func(
					context.Context,
					Claim,
				) (Evidence, *Failure) {
					return Evidence{}, nil
				}),
			)
			result := runner.completeFailure(
				context.Background(),
				claim,
				fixtureNow,
				*transientFailure("RPC_FAILURE"),
			)
			if !errors.Is(result.err, test.wantErr) ||
				result.providerFailed != test.want.providerFailed ||
				result.stale != test.want.stale {
				t.Fatalf(
					"completeFailure() = %+v; want %+v err %v",
					result,
					test.want,
					test.wantErr,
				)
			}
		})
	}
}

func TestRunnerUtilityBoundaries(t *testing.T) {
	var nilRunner *Runner
	if nilRunner.InitialDone() != nil ||
		nilRunner.Snapshot() != (Snapshot{}) {
		t.Fatal("nil runner accessors are not fail-safe")
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := wait(cancelled, 0); !errors.Is(err, context.Canceled) ||
		!errors.Is(wait(cancelled, time.Hour), context.Canceled) {
		t.Fatal("wait did not honor cancellation")
	}
	if err := wait(context.Background(), 0); err != nil {
		t.Fatalf("zero wait error = %v", err)
	}

	cases := map[error]string{
		context.DeadlineExceeded: "TIMEOUT",
		context.Canceled:         "CANCELED",
		ErrInvalidContract:       "DATABASE_CONTRACT",
		ErrInvalidConfiguration:  "CONFIGURATION",
		ErrDatabaseUnavailable:   "DATABASE",
		ErrProvidersUnavailable:  "PROVIDERS_UNAVAILABLE",
		errors.New("unknown"):    "INTERNAL",
	}
	for err, want := range cases {
		if got := failureKind(err); got != want {
			t.Fatalf("failureKind(%v) = %q, want %q", err, got, want)
		}
	}
	if elapsed(fixtureNow.Add(-time.Second), fixtureNow) != 0 ||
		elapsed(fixtureNow.Add(20*time.Minute), fixtureNow) !=
			10*time.Minute {
		t.Fatal("elapsed duration is not bounded")
	}
	owner, err := newLeaseOwner()
	if err != nil || !validUUID(owner) {
		t.Fatalf("newLeaseOwner() = %q, %v", owner, err)
	}
}
