package rateingestor

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

type repositoryStub struct {
	mu          sync.Mutex
	claims      []Claim
	claimLimits []int
	claimErr    error
	ingest      IngestResult
	ingestErr   error
	complete    CompleteResult
	completeErr error
	completions []Completion
}

func (stub *repositoryStub) Claim(
	_ context.Context,
	_ string,
	_ int,
	intLimit int,
) ([]Claim, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.claimLimits = append(stub.claimLimits, intLimit)
	if stub.claimErr != nil {
		return nil, stub.claimErr
	}
	count := min(intLimit, len(stub.claims))
	claimed := append([]Claim(nil), stub.claims[:count]...)
	stub.claims = stub.claims[count:]
	return claimed, nil
}

func (stub *repositoryStub) Ingest(
	_ context.Context,
	_ Claim,
	_ Sample,
) (IngestResult, error) {
	return stub.ingest, stub.ingestErr
}

func (stub *repositoryStub) Complete(
	_ context.Context,
	_ Claim,
	completion Completion,
) (CompleteResult, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.completions = append(stub.completions, completion)
	return stub.complete, stub.completeErr
}

type collectorStub struct {
	sample  Sample
	failure *Failure
}

func (stub collectorStub) Collect(
	context.Context,
	Claim,
) (Sample, *Failure) {
	return stub.sample, stub.failure
}

func TestRunnerIngestsAndCompletesSuccessfulObservation(t *testing.T) {
	claim := validTestClaim()
	now := time.Now().UTC().Round(0)
	claim.LeaseExpiresAt = now.Add(time.Minute)
	observationID := "018f47d2-4c5e-7a4b-8c6d-123456789006"
	sourceStatus := "HEALTHY"
	failures := int32(0)
	nextPoll := now.Add(10 * time.Second)
	repository := &repositoryStub{
		claims: []Claim{claim},
		ingest: IngestResult{
			Status:         "INGESTED",
			ObservationID:  &observationID,
			EvidenceSHA256: make([]byte, 32),
		},
		complete: CompleteResult{
			Status:              "COMPLETED",
			SourceStatus:        &sourceStatus,
			ConsecutiveFailures: &failures,
			NextPollAt:          &nextPoll,
		},
	}
	runner := newTestRunner(
		t,
		repository,
		collectorStub{sample: validTestSample()},
		now,
	)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatalf("runCycle() error = %v", err)
	}
	if result.claimed != 1 ||
		result.ingested != 1 ||
		result.replayed != 0 ||
		result.providerFailures != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if len(repository.completions) != 1 ||
		repository.completions[0].Outcome != OutcomeSuccess ||
		repository.completions[0].ErrorCode != nil {
		t.Fatalf("unexpected completions: %+v", repository.completions)
	}
}

func TestRunnerPersistsOnlyClassifiedProviderFailure(t *testing.T) {
	claim := validTestClaim()
	now := time.Now().UTC().Round(0)
	claim.LeaseExpiresAt = now.Add(time.Minute)
	sourceStatus := "DEGRADED"
	failures := int32(1)
	nextPoll := now.Add(10 * time.Second)
	status := 429
	repository := &repositoryStub{
		claims: []Claim{claim},
		complete: CompleteResult{
			Status:              "COMPLETED",
			SourceStatus:        &sourceStatus,
			ConsecutiveFailures: &failures,
			NextPollAt:          &nextPoll,
		},
	}
	runner := newTestRunner(
		t,
		repository,
		collectorStub{failure: &Failure{
			Outcome:    OutcomeTransientFailure,
			Code:       "HTTP_429",
			HTTPStatus: &status,
		}},
		now,
	)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatalf("runCycle() error = %v", err)
	}
	if result.providerFailures != 1 || len(repository.completions) != 1 {
		t.Fatalf(
			"result=%+v completions=%+v",
			result,
			repository.completions,
		)
	}
	completion := repository.completions[0]
	if completion.ErrorCode == nil ||
		*completion.ErrorCode != "HTTP_429" ||
		completion.HTTPStatus == nil ||
		*completion.HTTPStatus != 429 {
		t.Fatalf("unexpected completion: %+v", completion)
	}
}

func TestRunnerClaimsOnlyImmediatelyRunnableWaves(t *testing.T) {
	claim := validTestClaim()
	now := time.Now().UTC().Round(0)
	claim.LeaseExpiresAt = now.Add(time.Minute)
	observationID := "018f47d2-4c5e-7a4b-8c6d-123456789006"
	sourceStatus := "HEALTHY"
	failures := int32(0)
	nextPoll := now.Add(10 * time.Second)
	repository := &repositoryStub{
		claims: []Claim{claim, claim, claim, claim, claim},
		ingest: IngestResult{
			Status:         "INGESTED",
			ObservationID:  &observationID,
			EvidenceSHA256: make([]byte, 32),
		},
		complete: CompleteResult{
			Status:              "COMPLETED",
			SourceStatus:        &sourceStatus,
			ConsecutiveFailures: &failures,
			NextPollAt:          &nextPoll,
		},
	}
	runner := newTestRunner(
		t,
		repository,
		collectorStub{sample: validTestSample()},
		now,
	)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatalf("runCycle() error = %v", err)
	}
	if result.claimed != 4 ||
		result.ingested != 4 ||
		len(repository.completions) != 4 ||
		len(repository.claimLimits) != 2 ||
		repository.claimLimits[0] != 2 ||
		repository.claimLimits[1] != 2 ||
		len(repository.claims) != 1 {
		t.Fatalf(
			"unsafe claim waves: result=%+v limits=%v pending=%d",
			result,
			repository.claimLimits,
			len(repository.claims),
		)
	}
}

func TestRunnerFailsClosedOnInvalidDatabaseClaim(t *testing.T) {
	claim := validTestClaim()
	now := time.Now().UTC().Round(0)
	claim.LeaseExpiresAt = now.Add(time.Minute)
	claim.PaymentContractAddress = "TWrong"
	sourceStatus := "CIRCUIT_OPEN"
	failures := int32(1)
	nextPoll := now.Add(time.Minute)
	repository := &repositoryStub{
		claims: []Claim{claim},
		complete: CompleteResult{
			Status:              "COMPLETED",
			SourceStatus:        &sourceStatus,
			ConsecutiveFailures: &failures,
			NextPollAt:          &nextPoll,
		},
	}
	runner := newTestRunner(
		t,
		repository,
		collectorStub{sample: validTestSample()},
		now,
	)

	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatalf("runCycle() error = %v", err)
	}
	if result.providerFailures != 1 ||
		len(repository.completions) != 1 ||
		repository.completions[0].ErrorCode == nil ||
		*repository.completions[0].ErrorCode !=
			"INVALID_PROVIDER_CONFIG" {
		t.Fatalf(
			"invalid claim was not quarantined: result=%+v completions=%+v",
			result,
			repository.completions,
		)
	}
}

func TestRunnerHealthRequiresFreshSuccessfulCycle(t *testing.T) {
	now := time.Now().UTC().Round(0)
	runner := newTestRunner(
		t,
		&repositoryStub{},
		collectorStub{},
		now,
	)
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("health passed before a successful cycle")
	}
	runner.recordSuccess(cycleResult{})
	if err := runner.Check(context.Background()); err != nil {
		t.Fatalf("health after success: %v", err)
	}
	runner.options.Now = func() time.Time {
		return now.Add(20 * time.Second)
	}
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("stale success passed health check")
	}
}

func newTestRunner(
	t *testing.T,
	repository Repository,
	collector Collector,
	now time.Time,
) *Runner {
	t.Helper()
	runner, err := NewRunner(
		repository,
		collector,
		RunnerOptions{
			Interval:         5 * time.Second,
			RunTimeout:       2 * time.Second,
			BatchSize:        4,
			MaxConcurrency:   2,
			MaxResponseBytes: 64 << 10,
			LeaseOwner:       "018f47d2-4c5e-4a4b-8c6d-123456789005",
			Now: func() time.Time {
				return now
			},
			Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		},
	)
	if err != nil {
		t.Fatalf("NewRunner() error = %v", err)
	}
	return runner
}
