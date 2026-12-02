package finalityattestor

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
	defaultMaxConcurrency = 4
	completionReserve     = 500 * time.Millisecond
)

type RunnerOptions struct {
	Interval       time.Duration
	RunTimeout     time.Duration
	BatchSize      int
	MaxConcurrency int
	LeaseOwner     string
	Now            func() time.Time
	Logger         *slog.Logger
}

type Snapshot struct {
	LastAttempt            time.Time
	LastPollSuccess        time.Time
	LastObservationSuccess time.Time
	LastProviderFailure    time.Time
	ProviderHealthy        bool
	ConsecutiveFailures    uint64
	Claimed                int
	Ingested               int
	Replayed               int
	ProviderFailures       int
	Conflicts              int
	Stale                  int
	LastFailureKind        string
}

type cycleResult struct {
	polled           bool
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
		options.RunTimeout < time.Second ||
		options.RunTimeout > 30*time.Second ||
		options.RunTimeout > options.Interval ||
		options.BatchSize < 1 ||
		options.BatchSize > 100 ||
		options.Logger == nil {
		return nil, ErrInvalidConfiguration
	}
	if options.MaxConcurrency == 0 {
		options.MaxConcurrency = min(
			options.BatchSize,
			defaultMaxConcurrency,
		)
	}
	if options.MaxConcurrency < 1 ||
		options.MaxConcurrency > options.BatchSize ||
		options.MaxConcurrency > 16 {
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
		isNilDependency(runner.collector) ||
		ctx == nil {
		return ErrInvalidConfiguration
	}
	if !runner.runState.CompareAndSwap(0, 1) {
		return errors.New("finality attestor runner is single-use")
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
		runner.recordCycle(result, err)
		if err != nil {
			kind := failureKind(err)
			runner.options.Logger.Error(
				"finality attestation cycle failed",
				slog.String("failure_kind", kind),
			)
			if errors.Is(err, ErrInvalidContract) ||
				errors.Is(err, ErrInvalidConfiguration) {
				return fmt.Errorf(
					"fatal finality attestation cycle: %w",
					err,
				)
			}
		} else {
			runner.options.Logger.Info(
				"finality attestation cycle completed",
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
	attemptedAt := runner.options.Now().UTC()
	runner.mu.Lock()
	runner.snapshot.LastAttempt = attemptedAt
	runner.mu.Unlock()

	ctx, cancel := context.WithTimeout(parent, runner.options.RunTimeout)
	defer cancel()
	if err := runner.repository.CheckBoundary(ctx); err != nil {
		return cycleResult{}, err
	}
	leaseSeconds := int(
		(runner.options.RunTimeout +
			completionReserve +
			time.Second - 1) / time.Second,
	)
	leaseSeconds = max(5, min(leaseSeconds, 300))
	claims, err := runner.repository.Claim(
		ctx,
		runner.options.LeaseOwner,
		leaseSeconds,
		runner.options.BatchSize,
	)
	if err != nil {
		return cycleResult{}, err
	}
	if len(claims) > runner.options.BatchSize {
		return cycleResult{}, ErrInvalidContract
	}

	result := cycleResult{
		polled:  true,
		claimed: len(claims),
	}
	if len(claims) == 0 {
		return result, nil
	}
	results := make(chan claimResult, len(claims))
	semaphore := make(chan struct{}, runner.options.MaxConcurrency)
	var workers sync.WaitGroup
claimLoop:
	for _, claim := range claims {
		if ctx.Err() != nil {
			break
		}
		select {
		case semaphore <- struct{}{}:
		case <-ctx.Done():
			break claimLoop
		}
		workers.Add(1)
		go func(claim Claim) {
			defer workers.Done()
			defer func() { <-semaphore }()
			results <- runner.processClaim(ctx, claim)
		}(claim)
	}
	workers.Wait()
	close(results)

	var cycleErrors []error
	for claimResult := range results {
		result.ingested += boolInt(claimResult.ingested)
		result.replayed += boolInt(claimResult.replayed)
		result.providerFailures += boolInt(
			claimResult.providerFailed,
		)
		result.conflicts += boolInt(claimResult.conflict)
		result.stale += boolInt(claimResult.stale)
		if claimResult.err != nil {
			cycleErrors = append(cycleErrors, claimResult.err)
		}
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	cycleErr := errors.Join(cycleErrors...)
	if cycleErr == nil &&
		result.claimed > 0 &&
		result.ingested == 0 &&
		result.replayed == 0 &&
		result.providerFailures == result.claimed {
		cycleErr = ErrProvidersUnavailable
	}
	return result, cycleErr
}

func (runner *Runner) processClaim(
	ctx context.Context,
	claim Claim,
) claimResult {
	startedAt := runner.options.Now().UTC()
	if claim.ValidateV1() != nil {
		return claimResult{err: ErrInvalidContract}
	}
	if !claim.LeaseExpiresAt.After(startedAt) {
		return claimResult{stale: true}
	}

	collectionTimeout := claim.RequestTimeout
	leaseAvailable := claim.LeaseExpiresAt.Sub(startedAt) -
		completionReserve
	if leaseAvailable <= 0 {
		return claimResult{stale: true}
	}
	collectionTimeout = min(collectionTimeout, leaseAvailable)
	if deadline, ok := ctx.Deadline(); ok {
		available := time.Until(deadline) - completionReserve
		if available <= 0 {
			return claimResult{err: context.DeadlineExceeded}
		}
		collectionTimeout = min(collectionTimeout, available)
	}
	collectionContext, cancel := context.WithTimeout(
		ctx,
		collectionTimeout,
	)
	evidence, failure := safeCollect(
		runner.collector,
		collectionContext,
		claim,
	)
	cancel()
	if ctx.Err() != nil {
		return claimResult{err: ctx.Err()}
	}
	if failure != nil {
		if !failure.valid() {
			failure = permanentFailure("COLLECTOR_CONTRACT")
		}
		return runner.completeFailure(
			ctx,
			claim,
			startedAt,
			*failure,
		)
	}
	if !evidence.validFor(claim) {
		return runner.completeFailure(
			ctx,
			claim,
			startedAt,
			*permanentFailure("INVALID_EVIDENCE"),
		)
	}

	ingestResult, err := runner.repository.Ingest(
		ctx,
		claim,
		evidence,
	)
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
				Latency: elapsed(
					runner.options.Now(),
					startedAt,
				),
			},
		)
		if completeErr != nil {
			return claimResult{err: completeErr}
		}
		switch completionResult.Status {
		case "COMPLETED":
			return claimResult{
				ingested: ingestResult.Status == "INGESTED",
				replayed: ingestResult.Status == "REPLAYED",
			}
		case "STALE_IDENTITY", "STALE_CONFIG", "STALE_LEASE":
			return claimResult{stale: true}
		default:
			return claimResult{err: ErrInvalidContract}
		}
	case "CONFLICT":
		result := runner.completeFailure(
			ctx,
			claim,
			startedAt,
			*permanentFailure("ATTESTATION_ID_CONFLICT"),
		)
		result.conflict = true
		return result
	case "STALE_IDENTITY", "STALE_CONFIG", "STALE_LEASE":
		return claimResult{stale: true}
	case "STALE_OBSERVATION":
		return runner.completeFailure(
			ctx,
			claim,
			startedAt,
			*transientFailure("STALE_OBSERVATION"),
		)
	case "INVALID_ARGUMENT", "NOT_FOUND":
		return claimResult{err: ErrInvalidContract}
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
			Outcome:   failure.Outcome,
			ErrorCode: &failure.Code,
			Latency: elapsed(
				runner.options.Now(),
				startedAt,
			),
		},
	)
	if err != nil {
		return claimResult{providerFailed: true, err: err}
	}
	switch completionResult.Status {
	case "COMPLETED":
		return claimResult{providerFailed: true}
	case "STALE_IDENTITY", "STALE_CONFIG", "STALE_LEASE":
		return claimResult{providerFailed: true, stale: true}
	default:
		return claimResult{
			providerFailed: true,
			err:            ErrInvalidContract,
		}
	}
}

func safeCollect(
	collector Collector,
	ctx context.Context,
	claim Claim,
) (evidence Evidence, failure *Failure) {
	defer func() {
		if recover() != nil {
			evidence = Evidence{}
			failure = permanentFailure("COLLECTOR_PANIC")
		}
	}()
	return collector.Collect(ctx, claim)
}

func (runner *Runner) Snapshot() Snapshot {
	if runner == nil {
		return Snapshot{}
	}
	runner.mu.RLock()
	defer runner.mu.RUnlock()
	return runner.snapshot
}

func (runner *Runner) Check(ctx context.Context) error {
	if runner == nil || ctx == nil {
		return ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	snapshot := runner.Snapshot()
	if snapshot.LastPollSuccess.IsZero() {
		return errors.New(
			"finality attestation claim poll has not completed successfully",
		)
	}
	now := runner.options.Now()
	pollAge := now.Sub(snapshot.LastPollSuccess)
	if pollAge < 0 {
		return errors.New(
			"finality attestation poll success time is in the future",
		)
	}
	maximumAge := 2*runner.options.Interval + runner.options.RunTimeout
	if pollAge > maximumAge {
		return errors.New("finality attestation claim poll is stale")
	}
	if snapshot.LastObservationSuccess.IsZero() {
		return errors.New(
			"finality attestation has no successful provider observation",
		)
	}
	observationAge := now.Sub(snapshot.LastObservationSuccess)
	if observationAge < 0 {
		return errors.New(
			"finality attestation observation success time is in the future",
		)
	}
	if observationAge > maximumAge {
		return errors.New(
			"finality attestation provider observation is stale",
		)
	}
	if !snapshot.LastProviderFailure.IsZero() &&
		now.Sub(snapshot.LastProviderFailure) < 0 {
		return errors.New(
			"finality attestation provider failure time is in the future",
		)
	}
	if !snapshot.ProviderHealthy {
		return errors.New(
			"finality attestation provider has not recovered",
		)
	}
	return nil
}

// recordCycle keeps scheduler health separate from provider health. An empty
// claim poll proves only that the database scheduler is reachable. It never
// creates or restores provider readiness. A provider failure remains unhealthy
// until a later cycle persists at least one valid observation without any
// provider failure.
func (runner *Runner) recordCycle(result cycleResult, cycleErr error) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	now := runner.options.Now().UTC()
	if result.polled {
		runner.snapshot.LastPollSuccess = now
	}
	successfulObservations := result.ingested + result.replayed
	if successfulObservations > 0 {
		runner.snapshot.LastObservationSuccess = now
	}
	if result.providerFailures > 0 {
		runner.snapshot.LastProviderFailure = now
		runner.snapshot.ProviderHealthy = false
	} else if successfulObservations > 0 {
		runner.snapshot.ProviderHealthy = true
	}
	runner.snapshot.Claimed = result.claimed
	runner.snapshot.Ingested = result.ingested
	runner.snapshot.Replayed = result.replayed
	runner.snapshot.ProviderFailures = result.providerFailures
	runner.snapshot.Conflicts = result.conflicts
	runner.snapshot.Stale = result.stale
	if cycleErr != nil {
		runner.snapshot.ConsecutiveFailures++
		runner.snapshot.LastFailureKind = failureKind(cycleErr)
	} else {
		runner.snapshot.ConsecutiveFailures = 0
		runner.snapshot.LastFailureKind = ""
	}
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
	case errors.Is(err, ErrProvidersUnavailable):
		return "PROVIDERS_UNAVAILABLE"
	default:
		return "INTERNAL"
	}
}

func elapsed(now time.Time, startedAt time.Time) time.Duration {
	duration := now.UTC().Sub(startedAt)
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
