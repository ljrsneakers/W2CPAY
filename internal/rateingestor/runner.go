package rateingestor

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxConcurrency = 8
	completionReserve     = 500 * time.Millisecond
)

type RunnerOptions struct {
	Interval         time.Duration
	RunTimeout       time.Duration
	BatchSize        int
	MaxConcurrency   int
	MaxResponseBytes int
	LeaseOwner       string
	Now              func() time.Time
	Logger           *slog.Logger
}

type Snapshot struct {
	LastAttempt        time.Time
	LastSuccess        time.Time
	ConsecutiveFailure uint64
	Claimed            int
	Ingested           int
	Replayed           int
	ProviderFailures   int
	Conflicts          int
	Stale              int
	LastFailureKind    string
}

type cycleResult struct {
	claimed          int
	ingested         int
	replayed         int
	providerFailures int
	conflicts        int
	stale            int
}

type claimResult struct {
	ingested       bool
	replayed       bool
	providerFailed bool
	conflict       bool
	stale          bool
	err            error
}

type Runner struct {
	repository Repository
	collector  Collector
	options    RunnerOptions

	initialDone chan struct{}
	initialOnce sync.Once
	runState    atomic.Uint32

	mu       sync.RWMutex
	snapshot Snapshot
}

func NewRunner(
	repository Repository,
	collector Collector,
	options RunnerOptions,
) (*Runner, error) {
	if isNilDependency(repository) ||
		isNilDependency(collector) ||
		options.Interval < time.Second ||
		options.Interval > time.Minute ||
		options.RunTimeout < 100*time.Millisecond ||
		options.RunTimeout > 30*time.Second ||
		options.RunTimeout > options.Interval ||
		options.BatchSize < 1 ||
		options.BatchSize > 100 ||
		options.MaxResponseBytes < 1024 ||
		options.MaxResponseBytes > 1<<20 ||
		options.Logger == nil {
		return nil, ErrInvalidConfiguration
	}
	if options.MaxConcurrency == 0 {
		options.MaxConcurrency = min(options.BatchSize, defaultMaxConcurrency)
	}
	if options.MaxConcurrency < 1 ||
		options.MaxConcurrency > options.BatchSize ||
		options.MaxConcurrency > 32 {
		return nil, ErrInvalidConfiguration
	}
	if options.LeaseOwner == "" {
		leaseOwner, err := newLeaseOwner()
		if err != nil {
			return nil, fmt.Errorf(
				"%w: generate lease owner",
				ErrInvalidConfiguration,
			)
		}
		options.LeaseOwner = leaseOwner
	}
	if !validUUID(options.LeaseOwner) {
		return nil, ErrInvalidConfiguration
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Runner{
		repository:  repository,
		collector:   collector,
		options:     options,
		initialDone: make(chan struct{}),
	}, nil
}

func (runner *Runner) InitialDone() <-chan struct{} {
	if runner == nil {
		return nil
	}
	return runner.initialDone
}

func (runner *Runner) Run(ctx context.Context) error {
	if runner == nil ||
		isNilDependency(runner.repository) ||
		isNilDependency(runner.collector) {
		return ErrInvalidConfiguration
	}
	if ctx == nil {
		return ErrInvalidConfiguration
	}
	if !runner.runState.CompareAndSwap(0, 1) {
		return errors.New("rate ingestor runner is single-use")
	}
	defer runner.runState.Store(2)

	delay := time.Duration(0)
	for {
		if err := wait(ctx, delay); err != nil {
			runner.markInitialDone()
			return nil
		}
		result, err := runner.runCycle(ctx)
		runner.markInitialDone()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			kind := failureKind(err)
			runner.recordFailure(kind)
			runner.options.Logger.Error(
				"rate ingestion cycle failed",
				slog.String("failure_kind", kind),
			)
			if errors.Is(err, ErrInvalidContract) ||
				errors.Is(err, ErrInvalidConfiguration) {
				return fmt.Errorf("fatal rate ingestion cycle: %w", err)
			}
		} else {
			runner.recordSuccess(result)
			runner.options.Logger.Info(
				"rate ingestion cycle completed",
				slog.Int("claimed_count", result.claimed),
				slog.Int("ingested_count", result.ingested),
				slog.Int("replayed_count", result.replayed),
				slog.Int(
					"provider_failure_count",
					result.providerFailures,
				),
				slog.Int("conflict_count", result.conflicts),
				slog.Int("stale_count", result.stale),
			)
		}
		delay = runner.options.Interval
	}
}

func (runner *Runner) runCycle(
	parent context.Context,
) (cycleResult, error) {
	attemptedAt := runner.options.Now().UTC().Round(0)
	runner.mu.Lock()
	runner.snapshot.LastAttempt = attemptedAt
	runner.mu.Unlock()

	ctx, cancel := context.WithTimeout(parent, runner.options.RunTimeout)
	defer cancel()
	leaseSeconds := int(
		(runner.options.RunTimeout +
			completionReserve +
			time.Second - 1) / time.Second,
	)
	leaseSeconds = max(5, min(leaseSeconds, 300))
	result := cycleResult{}
	var cycleErr error
	remaining := runner.options.BatchSize
	for remaining > 0 {
		if deadline, ok := ctx.Deadline(); ok &&
			time.Until(deadline) <= completionReserve {
			cycleErr = context.DeadlineExceeded
			break
		}
		claimLimit := min(remaining, runner.options.MaxConcurrency)
		claims, err := runner.repository.Claim(
			ctx,
			runner.options.LeaseOwner,
			leaseSeconds,
			claimLimit,
		)
		if err != nil {
			cycleErr = err
			break
		}
		if len(claims) > claimLimit {
			cycleErr = ErrInvalidContract
			break
		}
		result.claimed += len(claims)
		if len(claims) == 0 {
			break
		}

		results := make(chan claimResult, len(claims))
		var waitGroup sync.WaitGroup
		for _, claimedSource := range claims {
			claim := claimedSource
			waitGroup.Add(1)
			go func() {
				defer waitGroup.Done()
				results <- runner.processClaim(ctx, claim)
			}()
		}
		waitGroup.Wait()
		close(results)

		for claimResult := range results {
			result.ingested += boolInt(claimResult.ingested)
			result.replayed += boolInt(claimResult.replayed)
			result.providerFailures += boolInt(claimResult.providerFailed)
			result.conflicts += boolInt(claimResult.conflict)
			result.stale += boolInt(claimResult.stale)
			if claimResult.err != nil && cycleErr == nil {
				cycleErr = claimResult.err
			}
		}
		remaining -= len(claims)
		if cycleErr != nil || len(claims) < claimLimit {
			break
		}
	}
	if parent.Err() != nil {
		return cycleResult{}, parent.Err()
	}
	return result, cycleErr
}

func (runner *Runner) processClaim(
	ctx context.Context,
	claim Claim,
) claimResult {
	startedAt := runner.options.Now().UTC().Round(0)
	if err := claim.ValidateV1(runner.options.MaxResponseBytes); err != nil {
		return runner.completeFailure(
			ctx,
			claim,
			startedAt,
			Failure{
				Outcome: OutcomePermanentFailure,
				Code:    "INVALID_PROVIDER_CONFIG",
			},
		)
	}
	if !claim.LeaseExpiresAt.After(startedAt) {
		return claimResult{stale: true}
	}

	collectionTimeout := claim.RequestTimeout
	if deadline, ok := ctx.Deadline(); ok {
		available := time.Until(deadline) - completionReserve
		if available <= 0 {
			return claimResult{err: context.DeadlineExceeded}
		}
		collectionTimeout = min(collectionTimeout, available)
	}
	collectionCtx, cancel := context.WithTimeout(ctx, collectionTimeout)
	sample, failure := safeCollect(
		runner.collector,
		collectionCtx,
		claim,
	)
	cancel()

	if failure != nil {
		if !failure.valid() {
			failure = &Failure{
				Outcome: OutcomePermanentFailure,
				Code:    "COLLECTOR_CONTRACT",
			}
		}
		return runner.completeFailure(
			ctx,
			claim,
			startedAt,
			*failure,
		)
	}
	if !sample.valid() {
		return runner.completeFailure(
			ctx,
			claim,
			startedAt,
			Failure{
				Outcome: OutcomePermanentFailure,
				Code:    "INVALID_SAMPLE",
			},
		)
	}

	ingestResult, err := runner.repository.Ingest(ctx, claim, sample)
	if err != nil {
		return claimResult{err: err}
	}
	switch ingestResult.Status {
	case "INGESTED", "REPLAYED":
		completionResult, completeErr := runner.repository.Complete(
			ctx,
			claim,
			Completion{
				Outcome: OutcomeSuccess,
				Latency: elapsed(runner.options.Now(), startedAt),
			},
		)
		if completeErr != nil {
			return claimResult{err: completeErr}
		}
		if completionResult.Status == "STALE_LEASE" ||
			completionResult.Status == "STALE_CONFIG" {
			return claimResult{stale: true}
		}
		if completionResult.Status != "COMPLETED" {
			return claimResult{err: ErrInvalidContract}
		}
		return claimResult{
			ingested: ingestResult.Status == "INGESTED",
			replayed: ingestResult.Status == "REPLAYED",
		}
	case "CONFLICT":
		result := runner.completeFailure(
			ctx,
			claim,
			startedAt,
			Failure{
				Outcome: OutcomePermanentFailure,
				Code:    "OBSERVATION_CONFLICT",
			},
		)
		result.conflict = true
		return result
	case "STALE_LEASE":
		return claimResult{stale: true}
	case "STALE":
		return runner.completeFailure(
			ctx,
			claim,
			startedAt,
			Failure{
				Outcome: OutcomeTransientFailure,
				Code:    "STALE_OBSERVATION",
			},
		)
	case "INELIGIBLE", "INVALID_ARGUMENT":
		return runner.completeFailure(
			ctx,
			claim,
			startedAt,
			Failure{
				Outcome: OutcomePermanentFailure,
				Code:    "INGEST_REJECTED",
			},
		)
	default:
		return claimResult{err: ErrInvalidContract}
	}
}

func (runner *Runner) completeFailure(
	ctx context.Context,
	claim Claim,
	startedAt time.Time,
	failure Failure,
) claimResult {
	completionResult, err := runner.repository.Complete(
		ctx,
		claim,
		Completion{
			Outcome:    failure.Outcome,
			ErrorCode:  &failure.Code,
			HTTPStatus: failure.HTTPStatus,
			Latency:    elapsed(runner.options.Now(), startedAt),
		},
	)
	if err != nil {
		return claimResult{providerFailed: true, err: err}
	}
	if completionResult.Status == "STALE_LEASE" ||
		completionResult.Status == "STALE_CONFIG" {
		return claimResult{providerFailed: true, stale: true}
	}
	if completionResult.Status != "COMPLETED" {
		return claimResult{
			providerFailed: true,
			err:            ErrInvalidContract,
		}
	}
	return claimResult{providerFailed: true}
}

func safeCollect(
	collector Collector,
	ctx context.Context,
	claim Claim,
) (
	sample Sample,
	failure *Failure,
) {
	defer func() {
		if recover() != nil {
			sample = Sample{}
			failure = &Failure{
				Outcome: OutcomePermanentFailure,
				Code:    "COLLECTOR_PANIC",
			}
		}
	}()
	return collector.Collect(ctx, claim)
}

func (runner *Runner) Check(ctx context.Context) error {
	if runner == nil || ctx == nil {
		return ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	snapshot := runner.Snapshot()
	if snapshot.LastSuccess.IsZero() {
		return errors.New("rate ingestion has not completed successfully")
	}
	age := runner.options.Now().Sub(snapshot.LastSuccess)
	if age < 0 {
		return errors.New("rate ingestion success time is in the future")
	}
	if age > 2*runner.options.Interval+runner.options.RunTimeout {
		return errors.New("rate ingestion success is stale")
	}
	return nil
}

func (runner *Runner) Snapshot() Snapshot {
	if runner == nil {
		return Snapshot{}
	}
	runner.mu.RLock()
	defer runner.mu.RUnlock()
	return runner.snapshot
}

func (runner *Runner) recordSuccess(result cycleResult) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.LastSuccess = runner.options.Now().UTC().Round(0)
	runner.snapshot.ConsecutiveFailure = 0
	runner.snapshot.Claimed = result.claimed
	runner.snapshot.Ingested = result.ingested
	runner.snapshot.Replayed = result.replayed
	runner.snapshot.ProviderFailures = result.providerFailures
	runner.snapshot.Conflicts = result.conflicts
	runner.snapshot.Stale = result.stale
	runner.snapshot.LastFailureKind = ""
}

func (runner *Runner) recordFailure(kind string) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.ConsecutiveFailure++
	runner.snapshot.LastFailureKind = kind
}

func (runner *Runner) markInitialDone() {
	runner.initialOnce.Do(func() {
		close(runner.initialDone)
	})
}

func newLeaseOwner() (string, error) {
	var raw [16]byte
	if _, err := cryptorand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf(
		"%x-%x-%x-%x-%x",
		raw[0:4],
		raw[4:6],
		raw[6:8],
		raw[8:10],
		raw[10:16],
	), nil
}

func wait(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func failureKind(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "TIMEOUT"
	case errors.Is(err, context.Canceled):
		return "CANCELED"
	case errors.Is(err, ErrInvalidContract):
		return "DATABASE_CONTRACT"
	case errors.Is(err, ErrInvalidConfiguration):
		return "CONFIGURATION"
	case errors.Is(err, ErrDatabaseUnavailable):
		return "DATABASE"
	default:
		return "INTERNAL"
	}
}

func elapsed(now time.Time, startedAt time.Time) time.Duration {
	duration := now.UTC().Round(0).Sub(startedAt)
	if duration < 0 {
		return 0
	}
	return min(duration, 10*time.Minute)
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
