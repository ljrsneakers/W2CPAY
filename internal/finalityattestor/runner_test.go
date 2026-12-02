package finalityattestor

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type repositoryStub struct {
	boundaryErr  error
	claims       []Claim
	claimErr     error
	ingestResult IngestResult
	ingestErr    error
	complete     CompleteResult
	completeErr  error

	mu          sync.Mutex
	completions []Completion
	claimCalls  int
	ingestCalls int
}

func (stub *repositoryStub) CheckBoundary(context.Context) error {
	return stub.boundaryErr
}

func (stub *repositoryStub) Claim(
	context.Context,
	string,
	int,
	int,
) ([]Claim, error) {
	stub.mu.Lock()
	stub.claimCalls++
	stub.mu.Unlock()
	return append([]Claim(nil), stub.claims...), stub.claimErr
}

func (stub *repositoryStub) Ingest(
	context.Context,
	Claim,
	Evidence,
) (IngestResult, error) {
	stub.mu.Lock()
	defer stub.mu.Unlock()
	stub.ingestCalls++
	return stub.ingestResult, stub.ingestErr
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

type collectorFunc func(context.Context, Claim) (Evidence, *Failure)

func (function collectorFunc) Collect(
	ctx context.Context,
	claim Claim,
) (Evidence, *Failure) {
	return function(ctx, claim)
}

func TestRunnerChecksDatabaseBoundaryBeforeClaim(t *testing.T) {
	repository := &repositoryStub{boundaryErr: ErrInvalidContract}
	runner := newTestRunner(
		t,
		repository,
		collectorFunc(func(
			context.Context,
			Claim,
		) (Evidence, *Failure) {
			t.Fatal("collector must not run after boundary failure")
			return Evidence{}, nil
		}),
	)
	result, err := runner.runCycle(context.Background())
	if !errors.Is(err, ErrInvalidContract) || result != (cycleResult{}) {
		t.Fatalf("runCycle() = %+v, %v", result, err)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.claimCalls != 0 {
		t.Fatalf("Claim() calls = %d", repository.claimCalls)
	}
}

func TestRunnerCompletesSuccessOnlyAfterAttestation(t *testing.T) {
	claim := validClaim(t)
	evidence := validEvidence(t, claim)
	repository := &repositoryStub{
		claims: []Claim{claim},
		ingestResult: IngestResult{
			Status: "INGESTED",
			AttestationID: stringPointer(
				"018f47d2-4c5e-7a4b-8c6d-123456789106",
			),
			EventFingerprint: makeNonzeroDigest(0x33),
		},
		complete: completedProbeResult("HEALTHY", 0),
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
	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.ingested != 1 ||
		result.replayed != 0 ||
		result.providerFailures != 0 {
		t.Fatalf("unexpected cycle result: %+v", result)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.ingestCalls != 1 ||
		len(repository.completions) != 1 ||
		repository.completions[0].Outcome != OutcomeSuccess ||
		repository.completions[0].ErrorCode != nil {
		t.Fatalf(
			"unexpected repository calls: ingest=%d completion=%+v",
			repository.ingestCalls,
			repository.completions,
		)
	}
}

func TestRunnerNeverCompletesConflictAsSuccess(t *testing.T) {
	claim := validClaim(t)
	repository := &repositoryStub{
		claims: []Claim{claim},
		ingestResult: IngestResult{
			Status: "CONFLICT",
			AttestationID: stringPointer(
				"018f47d2-4c5e-7a4b-8c6d-123456789106",
			),
			EventFingerprint: makeNonzeroDigest(0x33),
		},
		complete: completedProbeResult("CIRCUIT_OPEN", 1),
	}
	runner := newTestRunner(
		t,
		repository,
		collectorFunc(func(
			context.Context,
			Claim,
		) (Evidence, *Failure) {
			return validEvidence(t, claim), nil
		}),
	)
	result, err := runner.runCycle(context.Background())
	if !errors.Is(err, ErrProvidersUnavailable) {
		t.Fatalf("runCycle() error = %v", err)
	}
	if result.conflicts != 1 || result.providerFailures != 1 {
		t.Fatalf("unexpected conflict result: %+v", result)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.completions) != 1 ||
		repository.completions[0].Outcome != OutcomePermanentFailure ||
		repository.completions[0].ErrorCode == nil ||
		*repository.completions[0].ErrorCode !=
			"ATTESTATION_ID_CONFLICT" {
		t.Fatalf(
			"conflict was completed incorrectly: %+v",
			repository.completions,
		)
	}
}

func TestRunnerDoesNotCompleteStaleLease(t *testing.T) {
	claim := validClaim(t)
	repository := &repositoryStub{
		claims: []Claim{claim},
		ingestResult: IngestResult{
			Status: "STALE_LEASE",
		},
	}
	runner := newTestRunner(
		t,
		repository,
		collectorFunc(func(
			context.Context,
			Claim,
		) (Evidence, *Failure) {
			return validEvidence(t, claim), nil
		}),
	)
	result, err := runner.runCycle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.stale != 1 {
		t.Fatalf("unexpected stale result: %+v", result)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.completions) != 0 {
		t.Fatalf(
			"stale lease was completed: %+v",
			repository.completions,
		)
	}
}

func TestRunnerCompletesProviderFailureWithoutIngest(t *testing.T) {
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
	result, err := runner.runCycle(context.Background())
	if !errors.Is(err, ErrProvidersUnavailable) {
		t.Fatalf("runCycle() error = %v", err)
	}
	if result.providerFailures != 1 {
		t.Fatalf("unexpected provider failure result: %+v", result)
	}
	if checkErr := runner.Check(context.Background()); checkErr == nil {
		t.Fatal("all-provider failure incorrectly published readiness")
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if repository.ingestCalls != 0 ||
		len(repository.completions) != 1 ||
		repository.completions[0].Outcome !=
			OutcomeTransientFailure {
		t.Fatalf(
			"unexpected repository calls: ingest=%d completion=%+v",
			repository.ingestCalls,
			repository.completions,
		)
	}
}

func TestRunnerTreatsDatabaseContractViolationAsFatal(t *testing.T) {
	claim := validClaim(t)
	repository := &repositoryStub{
		claims: []Claim{claim},
		ingestResult: IngestResult{
			Status: "INVALID_ARGUMENT",
		},
	}
	runner := newTestRunner(
		t,
		repository,
		collectorFunc(func(
			context.Context,
			Claim,
		) (Evidence, *Failure) {
			return validEvidence(t, claim), nil
		}),
	)
	_, err := runner.runCycle(context.Background())
	if !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("runCycle() error = %v", err)
	}
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if len(repository.completions) != 0 {
		t.Fatal("invalid ingest contract was hidden by completion")
	}
}

func newTestRunner(
	t *testing.T,
	repository Repository,
	collector Collector,
) *Runner {
	t.Helper()
	runner, err := NewRunner(
		repository,
		collector,
		RunnerOptions{
			Interval:       2 * time.Second,
			RunTimeout:     time.Second,
			BatchSize:      4,
			MaxConcurrency: 2,
			LeaseOwner:     validClaim(t).LeaseOwner,
			Now:            func() time.Time { return fixtureNow },
			Logger:         discardLogger(),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func completedProbeResult(
	status string,
	failures int32,
) CompleteResult {
	next := fixtureNow.Add(time.Minute)
	return CompleteResult{
		Status:              "COMPLETED",
		ProbeStatus:         &status,
		ConsecutiveFailures: &failures,
		NextProbeAt:         &next,
	}
}

func stringPointer(value string) *string {
	return &value
}

func makeNonzeroDigest(fill byte) []byte {
	result := make([]byte, 32)
	for index := range result {
		result[index] = fill
	}
	return result
}
