package rateingestor

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

type panicCollector struct{}

func (panicCollector) Collect(context.Context, Claim) (Sample, *Failure) {
	panic("must be sanitized")
}

func TestRunnerRunPublishesInitialHealthAndStops(t *testing.T) {
	now := time.Now().UTC().Round(0)
	runner := newTestRunner(
		t,
		&repositoryStub{},
		collectorStub{},
		now,
	)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runner.Run(ctx)
	}()
	select {
	case <-runner.InitialDone():
	case <-time.After(time.Second):
		t.Fatal("initial cycle did not finish")
	}
	if err := runner.Check(context.Background()); err != nil {
		t.Fatalf("runner health = %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("runner did not stop")
	}
	if err := runner.Run(context.Background()); err == nil {
		t.Fatal("single-use runner restarted")
	}
}

func TestRunnerRunClassifiesTransientAndFatalRepositoryFailures(t *testing.T) {
	now := time.Now().UTC().Round(0)
	transient := newTestRunner(
		t,
		&repositoryStub{claimErr: ErrDatabaseUnavailable},
		collectorStub{},
		now,
	)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- transient.Run(ctx)
	}()
	select {
	case <-transient.InitialDone():
	case <-time.After(time.Second):
		t.Fatal("transient initial cycle did not finish")
	}
	if snapshot := transient.Snapshot(); snapshot.ConsecutiveFailure != 1 ||
		snapshot.LastFailureKind != "DATABASE" {
		t.Fatalf("transient snapshot = %+v", snapshot)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("transient Run() stop = %v", err)
	}

	fatal := newTestRunner(
		t,
		&repositoryStub{claimErr: ErrInvalidContract},
		collectorStub{},
		now,
	)
	if err := fatal.Run(context.Background()); !errors.Is(
		err,
		ErrInvalidContract,
	) {
		t.Fatalf("fatal Run() error = %v", err)
	}
}

func TestRunnerProcessClaimStatusMatrix(t *testing.T) {
	now := time.Now().UTC().Round(0)
	claim := validTestClaim()
	claim.LeaseExpiresAt = now.Add(time.Minute)
	observationID := "018f47d2-4c5e-7a4b-8c6d-123456789006"
	hash := make([]byte, 32)
	healthy := "HEALTHY"
	failures := int32(0)
	nextPoll := now.Add(time.Minute)
	completed := CompleteResult{
		Status:              "COMPLETED",
		SourceStatus:        &healthy,
		ConsecutiveFailures: &failures,
		NextPollAt:          &nextPoll,
	}

	testCases := []struct {
		name         string
		ingest       IngestResult
		ingestErr    error
		complete     CompleteResult
		collector    Collector
		wantIngested bool
		wantReplayed bool
		wantConflict bool
		wantStale    bool
		wantProvider bool
		wantError    bool
	}{
		{
			name: "replayed",
			ingest: IngestResult{
				Status:         "REPLAYED",
				ObservationID:  &observationID,
				Replayed:       true,
				EvidenceSHA256: hash,
			},
			complete:     completed,
			collector:    collectorStub{sample: validTestSample()},
			wantReplayed: true,
		},
		{
			name: "conflict",
			ingest: IngestResult{
				Status:         "CONFLICT",
				ObservationID:  &observationID,
				EvidenceSHA256: hash,
			},
			complete:     completed,
			collector:    collectorStub{sample: validTestSample()},
			wantConflict: true,
			wantProvider: true,
		},
		{
			name: "stale observation",
			ingest: IngestResult{
				Status:         "STALE",
				EvidenceSHA256: hash,
			},
			complete:     completed,
			collector:    collectorStub{sample: validTestSample()},
			wantProvider: true,
		},
		{
			name: "stale lease",
			ingest: IngestResult{
				Status:         "STALE_LEASE",
				EvidenceSHA256: hash,
			},
			complete:  completed,
			collector: collectorStub{sample: validTestSample()},
			wantStale: true,
		},
		{
			name: "ineligible",
			ingest: IngestResult{
				Status:         "INELIGIBLE",
				EvidenceSHA256: hash,
			},
			complete:     completed,
			collector:    collectorStub{sample: validTestSample()},
			wantProvider: true,
		},
		{
			name:      "unknown ingest status",
			ingest:    IngestResult{Status: "UNKNOWN"},
			complete:  completed,
			collector: collectorStub{sample: validTestSample()},
			wantError: true,
		},
		{
			name:      "database ingest failure",
			ingestErr: ErrDatabaseUnavailable,
			complete:  completed,
			collector: collectorStub{sample: validTestSample()},
			wantError: true,
		},
		{
			name:         "invalid sample",
			complete:     completed,
			collector:    collectorStub{sample: Sample{}},
			wantProvider: true,
		},
		{
			name:         "collector panic",
			complete:     completed,
			collector:    panicCollector{},
			wantProvider: true,
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			repository := &repositoryStub{
				ingest:    test.ingest,
				ingestErr: test.ingestErr,
				complete:  test.complete,
			}
			runner := newTestRunner(
				t,
				repository,
				test.collector,
				now,
			)
			result := runner.processClaim(context.Background(), claim)
			if result.ingested != test.wantIngested ||
				result.replayed != test.wantReplayed ||
				result.conflict != test.wantConflict ||
				result.stale != test.wantStale ||
				result.providerFailed != test.wantProvider ||
				(result.err != nil) != test.wantError {
				t.Fatalf("processClaim() = %+v", result)
			}
		})
	}
}

func TestRunnerCompletionFenceAndCollectorContract(t *testing.T) {
	now := time.Now().UTC().Round(0)
	claim := validTestClaim()
	claim.LeaseExpiresAt = now.Add(time.Minute)
	staleStatus := "HEALTHY"
	failures := int32(0)
	repository := &repositoryStub{
		complete: CompleteResult{
			Status:              "STALE_LEASE",
			SourceStatus:        &staleStatus,
			ConsecutiveFailures: &failures,
		},
	}
	invalidFailure := &Failure{
		Outcome: "WRONG",
		Code:    "bad code",
	}
	runner := newTestRunner(
		t,
		repository,
		collectorStub{failure: invalidFailure},
		now,
	)
	result := runner.processClaim(context.Background(), claim)
	if !result.providerFailed || !result.stale || result.err != nil {
		t.Fatalf("stale completion result = %+v", result)
	}
	if len(repository.completions) != 1 ||
		repository.completions[0].ErrorCode == nil ||
		*repository.completions[0].ErrorCode != "COLLECTOR_CONTRACT" {
		t.Fatalf("collector contract was not sanitized: %+v", repository.completions)
	}

	expired := claim
	expired.LeaseExpiresAt = now
	if result := runner.processClaim(
		context.Background(),
		expired,
	); !result.stale || result.providerFailed {
		t.Fatalf("expired claim result = %+v", result)
	}
}

func TestRunnerOptionAndUtilityBoundaries(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	base := RunnerOptions{
		Interval:         5 * time.Second,
		RunTimeout:       time.Second,
		BatchSize:        1,
		MaxResponseBytes: 64 << 10,
		Logger:           logger,
	}
	runner, err := NewRunner(
		&repositoryStub{},
		collectorStub{},
		base,
	)
	if err != nil || !validUUID(runner.options.LeaseOwner) ||
		runner.options.MaxConcurrency != 1 {
		t.Fatalf("default options = %+v, %v", runner, err)
	}
	for name, mutate := range map[string]func(*RunnerOptions){
		"interval": func(options *RunnerOptions) {
			options.Interval = 0
		},
		"timeout": func(options *RunnerOptions) {
			options.RunTimeout = 6 * time.Second
		},
		"batch": func(options *RunnerOptions) {
			options.BatchSize = 101
		},
		"concurrency": func(options *RunnerOptions) {
			options.MaxConcurrency = 2
		},
		"response": func(options *RunnerOptions) {
			options.MaxResponseBytes = 1
		},
		"logger": func(options *RunnerOptions) {
			options.Logger = nil
		},
		"lease owner": func(options *RunnerOptions) {
			options.LeaseOwner = "bad"
		},
	} {
		t.Run(name, func(t *testing.T) {
			options := base
			mutate(&options)
			if _, err := NewRunner(
				&repositoryStub{},
				collectorStub{},
				options,
			); !errors.Is(err, ErrInvalidConfiguration) {
				t.Fatalf("invalid options accepted: %+v, %v", options, err)
			}
		})
	}

	for err, expected := range map[error]string{
		context.DeadlineExceeded: "TIMEOUT",
		context.Canceled:         "CANCELED",
		ErrInvalidContract:       "DATABASE_CONTRACT",
		ErrInvalidConfiguration:  "CONFIGURATION",
		ErrDatabaseUnavailable:   "DATABASE",
		errors.New("other"):      "INTERNAL",
	} {
		if actual := failureKind(err); actual != expected {
			t.Fatalf("failureKind(%v)=%s", err, actual)
		}
	}
	if elapsed(time.Now(), time.Now().Add(time.Second)) != 0 ||
		elapsed(time.Now().Add(11*time.Minute), time.Now()) !=
			10*time.Minute {
		t.Fatal("elapsed bounds are incorrect")
	}
}

func TestWaitAndConcurrentClaimCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(wait(ctx, time.Second), context.Canceled) ||
		!errors.Is(wait(ctx, 0), context.Canceled) {
		t.Fatal("wait did not preserve cancellation")
	}

	now := time.Now().UTC().Round(0)
	claim := validTestClaim()
	claim.LeaseExpiresAt = now.Add(time.Minute)
	var calls atomic.Int32
	blocking := collectorFunction(func(
		ctx context.Context,
		_ Claim,
	) (Sample, *Failure) {
		calls.Add(1)
		<-ctx.Done()
		return Sample{}, &Failure{
			Outcome: OutcomeTransientFailure,
			Code:    "TIMEOUT",
		}
	})
	sourceStatus := "HEALTHY"
	failureCount := int32(0)
	nextPoll := now.Add(time.Minute)
	repository := &repositoryStub{
		claims: []Claim{claim, claim},
		complete: CompleteResult{
			Status:              "COMPLETED",
			SourceStatus:        &sourceStatus,
			ConsecutiveFailures: &failureCount,
			NextPollAt:          &nextPoll,
		},
	}
	runner := newTestRunner(t, repository, blocking, now)
	runner.options.RunTimeout = 600 * time.Millisecond
	runner.options.MaxConcurrency = 1
	_, err := runner.runCycle(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("bounded cycle error = %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("collector calls = %d", calls.Load())
	}
}

type collectorFunction func(
	context.Context,
	Claim,
) (Sample, *Failure)

func (function collectorFunction) Collect(
	ctx context.Context,
	claim Claim,
) (Sample, *Failure) {
	return function(ctx, claim)
}
