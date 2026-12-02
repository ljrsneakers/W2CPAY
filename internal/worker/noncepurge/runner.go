package noncepurge

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sync"
	"sync/atomic"
	"time"
)

const (
	MinBatchesPerRun = 1
	MaxBatchesPerRun = 100
)

// RunnerOptions controls bounded maintenance work. Production configuration is
// loaded by internal/platform/config; the explicit fields keep unit tests
// deterministic and prevent hidden global state.
type RunnerOptions struct {
	Interval       time.Duration
	Timeout        time.Duration
	BatchSize      int
	MaxBatches     int
	InitialBackoff time.Duration
	StaleAfter     time.Duration
	Now            func() time.Time
	Jitter         func(time.Duration) time.Duration
	Logger         *slog.Logger
}

// Snapshot exposes non-sensitive scheduler evidence for tests and future
// internal health reporting.
type Snapshot struct {
	LastAttempt                time.Time
	LastSuccess                time.Time
	LastPeerObserved           time.Time
	ConsecutiveFailures        uint64
	LastAcquired               bool
	LastAPINoncesDeleted       int
	LastQuoteCandidatesDeleted int
	LastBatches                int
	LastSaturated              bool
}

type cycleResult struct {
	Acquired               bool
	APINoncesDeleted       int
	QuoteCandidatesDeleted int
	Batches                int
	Saturated              bool
}

// Runner performs an immediate runtime-evidence maintenance attempt, then
// schedules bounded retries or the normal interval until its context is
// canceled.
type Runner struct {
	purger Purger
	opts   RunnerOptions

	initialDone chan struct{}
	initialOnce sync.Once

	mu       sync.RWMutex
	snapshot Snapshot
	runState atomic.Uint32
}

func NewRunner(purger Purger, options RunnerOptions) (*Runner, error) {
	if isNilDependency(purger) {
		return nil, errors.New("runtime evidence purger is required")
	}
	if options.Interval <= 0 {
		return nil, errors.New(
			"runtime evidence maintenance interval must be positive",
		)
	}
	if options.Timeout <= 0 || options.Timeout > options.Interval {
		return nil, errors.New(
			"runtime evidence maintenance timeout must be positive and not exceed its interval",
		)
	}
	if options.BatchSize < MinBatchSize || options.BatchSize > MaxBatchSize {
		return nil, fmt.Errorf(
			"runtime evidence maintenance batch size must be between %d and %d",
			MinBatchSize,
			MaxBatchSize,
		)
	}
	if options.MaxBatches < MinBatchesPerRun ||
		options.MaxBatches > MaxBatchesPerRun {
		return nil, fmt.Errorf(
			"runtime evidence maintenance max batches must be between %d and %d",
			MinBatchesPerRun,
			MaxBatchesPerRun,
		)
	}
	if options.InitialBackoff <= 0 ||
		options.InitialBackoff > options.Interval {
		return nil, errors.New(
			"runtime evidence maintenance initial backoff must be positive and not exceed its interval",
		)
	}
	if options.StaleAfter < options.Interval+options.Timeout {
		return nil, errors.New(
			"runtime evidence maintenance stale threshold must cover at least one interval and timeout",
		)
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Jitter == nil {
		options.Jitter = fullJitter
	}
	if options.Logger == nil {
		return nil, errors.New("runtime evidence maintenance logger is required")
	}

	return &Runner{
		purger:      purger,
		opts:        options,
		initialDone: make(chan struct{}),
	}, nil
}

// InitialDone closes after the first maintenance attempt finishes, whether it
// succeeds or fails. Process startup uses it to avoid publishing a healthy
// heartbeat before maintenance has actually been attempted.
func (runner *Runner) InitialDone() <-chan struct{} {
	if runner == nil {
		return nil
	}
	return runner.initialDone
}

func (runner *Runner) Run(ctx context.Context) error {
	if runner == nil || isNilDependency(runner.purger) {
		return errors.New(
			"runtime evidence maintenance runner is not initialized",
		)
	}
	if ctx == nil {
		return errors.New("runtime evidence maintenance context is required")
	}
	if !runner.runState.CompareAndSwap(0, 1) {
		return errors.New(
			"runtime evidence maintenance runner is single-use and already started",
		)
	}
	defer runner.runState.Store(2)

	delay := time.Duration(0)
	backoff := runner.opts.InitialBackoff
	for {
		if err := waitFor(ctx, delay); err != nil {
			return nil
		}

		result, err := runner.runCycle(ctx)
		if ctx.Err() != nil {
			runner.markInitialDone()
			return nil
		}

		if err != nil {
			runner.recordFailure()
			runner.markInitialDone()
			if isFatalError(err) {
				runner.opts.Logger.Error(
					"expired runtime evidence maintenance stopped",
					slog.String("failure_kind", failureKind(err)),
					slog.String(
						"postgres_sqlstate",
						postgresSQLState(err),
					),
					slog.Bool("retryable", false),
				)
				return fmt.Errorf(
					"fatal expired runtime evidence maintenance failure: %w",
					err,
				)
			}
			retryDelay := runner.opts.Jitter(backoff)
			if retryDelay < 0 || retryDelay > backoff {
				retryDelay = backoff
			}
			runner.opts.Logger.Error(
				"expired runtime evidence maintenance failed",
				slog.String("error", err.Error()),
				slog.String("failure_kind", failureKind(err)),
				slog.String(
					"postgres_sqlstate",
					postgresSQLState(err),
				),
				slog.Bool("retryable", true),
				slog.Duration("retry_in", retryDelay),
			)
			delay = retryDelay
			backoff = nextBackoff(backoff, runner.opts.Interval)
			continue
		}

		if !result.Acquired {
			runner.recordPeerObservation()
			runner.markInitialDone()
			delay = runner.opts.Jitter(runner.opts.InitialBackoff)
			if delay < 0 || delay > runner.opts.InitialBackoff {
				delay = runner.opts.InitialBackoff
			}
			runner.opts.Logger.Debug(
				"expired runtime evidence maintenance deferred",
				slog.String(
					"reason",
					"another worker holds the maintenance lock",
				),
				slog.Duration("retry_in", delay),
			)
			continue
		}

		runner.recordSuccess(result)
		runner.markInitialDone()
		backoff = runner.opts.InitialBackoff
		if result.Saturated {
			delay = runner.opts.InitialBackoff
		} else {
			delay = runner.opts.Interval
		}
		if result.Acquired {
			runner.opts.Logger.Info(
				"expired runtime evidence maintenance completed",
				slog.Int(
					"api_nonces_deleted_count",
					result.APINoncesDeleted,
				),
				slog.Int(
					"quote_candidates_deleted_count",
					result.QuoteCandidatesDeleted,
				),
				slog.Int("batch_count", result.Batches),
				slog.Bool("saturated", result.Saturated),
			)
		}
	}
}

func (runner *Runner) markInitialDone() {
	runner.initialOnce.Do(func() {
		close(runner.initialDone)
	})
}

// Check reports only scheduler freshness, never the underlying database error.
// Dependency details remain in structured Worker logs.
func (runner *Runner) Check(ctx context.Context) error {
	if runner == nil {
		return errors.New(
			"runtime evidence maintenance runner is not initialized",
		)
	}
	if ctx == nil {
		return errors.New(
			"runtime evidence maintenance health context is required",
		)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	snapshot := runner.Snapshot()
	if snapshot.LastSuccess.IsZero() {
		return errors.New(
			"runtime evidence maintenance has not completed successfully",
		)
	}
	age := runner.opts.Now().Sub(snapshot.LastSuccess)
	if age < 0 {
		return errors.New(
			"runtime evidence maintenance success time is in the future",
		)
	}
	if age > runner.opts.StaleAfter {
		return errors.New("runtime evidence maintenance success is stale")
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

func (runner *Runner) runCycle(ctx context.Context) (cycleResult, error) {
	attemptedAt := runner.opts.Now()
	runner.mu.Lock()
	runner.snapshot.LastAttempt = attemptedAt
	runner.mu.Unlock()

	runCtx, cancel := context.WithTimeout(ctx, runner.opts.Timeout)
	defer cancel()

	result := cycleResult{}
	for batch := 0; batch < runner.opts.MaxBatches; batch++ {
		purgeResult, err := runner.purger.Purge(
			runCtx,
			runner.opts.BatchSize,
		)
		if err != nil {
			return cycleResult{}, err
		}
		if !purgeResult.Acquired {
			if result.Acquired {
				// Transaction-scoped locks are released after each bounded
				// maintenance transaction. A peer may fairly take over
				// between batches.
				return result, nil
			}
			return cycleResult{
				Acquired: false,
			}, nil
		}
		result.Batches++
		result.Acquired = true
		result.APINoncesDeleted += purgeResult.APINoncesDeleted
		result.QuoteCandidatesDeleted += purgeResult.QuoteCandidatesDeleted
		if purgeResult.APINoncesDeleted < runner.opts.BatchSize &&
			purgeResult.QuoteCandidatesDeleted < runner.opts.BatchSize {
			return result, nil
		}
	}
	result.Saturated = true
	return result, nil
}

func (runner *Runner) recordFailure() {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.ConsecutiveFailures++
}

func (runner *Runner) recordPeerObservation() {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.LastPeerObserved = runner.opts.Now()
	runner.snapshot.ConsecutiveFailures = 0
	runner.snapshot.LastAcquired = false
	runner.snapshot.LastAPINoncesDeleted = 0
	runner.snapshot.LastQuoteCandidatesDeleted = 0
	runner.snapshot.LastBatches = 0
	runner.snapshot.LastSaturated = false
}

func (runner *Runner) recordSuccess(result cycleResult) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.LastSuccess = runner.opts.Now()
	runner.snapshot.ConsecutiveFailures = 0
	runner.snapshot.LastAcquired = result.Acquired
	runner.snapshot.LastAPINoncesDeleted = result.APINoncesDeleted
	runner.snapshot.LastQuoteCandidatesDeleted = result.QuoteCandidatesDeleted
	runner.snapshot.LastBatches = result.Batches
	runner.snapshot.LastSaturated = result.Saturated
}

func waitFor(ctx context.Context, delay time.Duration) error {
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

func nextBackoff(current, maximum time.Duration) time.Duration {
	if current >= maximum || current > maximum/2 {
		return maximum
	}
	return current * 2
}

func fullJitter(maximum time.Duration) time.Duration {
	if maximum <= 0 {
		return 0
	}
	random, err := cryptorand.Int(
		cryptorand.Reader,
		big.NewInt(int64(maximum)),
	)
	if err != nil {
		return maximum / 2
	}
	return time.Duration(random.Int64())
}
