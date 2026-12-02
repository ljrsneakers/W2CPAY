package paymentreconciler

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
)

// RunnerOptions contains process ceilings only. No chain or payment identity
// is configurable at this boundary.
type RunnerOptions struct {
	Interval       time.Duration
	RunTimeout     time.Duration
	BatchSize      int
	InitialBackoff time.Duration
	StaleAfter     time.Duration
	Now            func() time.Time
	Jitter         func(time.Duration) time.Duration
	Logger         *slog.Logger
}

// Snapshot exposes aggregate scheduler evidence for readiness and metrics.
type Snapshot struct {
	LastAttempt         time.Time
	LastSuccess         time.Time
	ConsecutiveFailures uint64
	Batch               BatchResult
	Saturated           bool
}

type cycleResult struct {
	batch     BatchResult
	saturated bool
}

// Runner immediately executes one bounded database cycle and then repeats
// using jittered exponential retry delays for explicitly transient failures.
type Runner struct {
	repository Repository
	options    RunnerOptions

	initialDone chan struct{}
	initialOnce sync.Once
	runState    atomic.Uint32

	mu       sync.RWMutex
	snapshot Snapshot
}

func NewRunner(
	repository Repository,
	options RunnerOptions,
) (*Runner, error) {
	if isNilDependency(repository) ||
		options.Interval < time.Second ||
		options.Interval > time.Minute ||
		options.RunTimeout < 100*time.Millisecond ||
		options.RunTimeout > 30*time.Second ||
		options.RunTimeout > options.Interval ||
		options.BatchSize < MinBatchSize ||
		options.BatchSize > MaxBatchSize ||
		options.InitialBackoff < 100*time.Millisecond ||
		options.InitialBackoff > options.Interval ||
		options.StaleAfter < options.Interval+options.RunTimeout ||
		options.Logger == nil {
		return nil, ErrInvalidConfiguration
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Jitter == nil {
		options.Jitter = fullJitter
	}

	return &Runner{
		repository:  repository,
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
		ctx == nil {
		return ErrInvalidConfiguration
	}
	if !runner.runState.CompareAndSwap(0, 1) {
		return fmt.Errorf(
			"%w: payment reconciler runner is single-use",
			ErrInvalidConfiguration,
		)
	}
	defer runner.runState.Store(2)

	delay := time.Duration(0)
	backoff := runner.options.InitialBackoff
	for {
		if err := waitFor(ctx, delay); err != nil {
			runner.markInitialDone()
			return nil
		}

		result, err := runner.runCycle(ctx)
		runner.markInitialDone()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			runner.recordFailure()
			if fatalError(err) {
				runner.options.Logger.Error(
					"payment reconciler stopped",
					slog.String("failure_kind", failureKind(err)),
					slog.Bool("retryable", false),
				)
				return fmt.Errorf(
					"fatal payment reconciler cycle: %w",
					err,
				)
			}

			retryDelay := boundedJitter(
				runner.options.Jitter,
				backoff,
			)
			runner.options.Logger.Error(
				"payment reconciler cycle failed",
				slog.String("failure_kind", failureKind(err)),
				slog.Bool("retryable", true),
				slog.Duration("retry_in", retryDelay),
			)
			delay = retryDelay
			backoff = nextBackoff(
				backoff,
				runner.options.Interval,
			)
			continue
		}

		runner.recordSuccess(result)
		backoff = runner.options.InitialBackoff
		if result.saturated {
			delay = boundedJitter(
				runner.options.Jitter,
				runner.options.InitialBackoff,
			)
		} else {
			delay = runner.options.Interval
		}
		runner.options.Logger.Info(
			"payment reconciliation cycle completed",
			slog.Int(
				"reconciliation_examined_count",
				result.batch.Examined,
			),
			slog.Int(
				"reconciliation_escalated_count",
				result.batch.Escalated,
			),
			slog.Int(
				"reconciliation_appended_count",
				result.batch.Appended,
			),
			slog.Int(
				"reconciliation_skipped_count",
				result.batch.Skipped,
			),
			slog.Bool("saturated", result.saturated),
		)
	}
}

func (runner *Runner) Check(ctx context.Context) error {
	if runner == nil || isNilDependency(runner.repository) || ctx == nil {
		return ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	snapshot := runner.Snapshot()
	if snapshot.LastSuccess.IsZero() {
		return errors.New(
			"payment reconciler has not completed successfully",
		)
	}
	age := runner.options.Now().Sub(snapshot.LastSuccess)
	if age < 0 {
		return errors.New(
			"payment reconciler success time is in the future",
		)
	}
	if age > runner.options.StaleAfter {
		return errors.New("payment reconciler success is stale")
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

func (runner *Runner) runCycle(
	parent context.Context,
) (cycleResult, error) {
	attemptedAt := runner.options.Now().UTC()
	runner.mu.Lock()
	runner.snapshot.LastAttempt = attemptedAt
	runner.mu.Unlock()

	ctx, cancel := context.WithTimeout(
		parent,
		runner.options.RunTimeout,
	)
	defer cancel()

	if err := runner.repository.CheckBoundary(ctx); err != nil {
		return cycleResult{}, err
	}
	batch, err := runner.repository.Reconcile(
		ctx,
		runner.options.BatchSize,
	)
	if err != nil {
		return cycleResult{}, err
	}
	if !batch.valid(runner.options.BatchSize) {
		return cycleResult{}, ErrInvalidContract
	}

	return cycleResult{
		batch:     batch,
		saturated: batch.Examined == runner.options.BatchSize,
	}, nil
}

func (runner *Runner) markInitialDone() {
	runner.initialOnce.Do(func() {
		close(runner.initialDone)
	})
}

func (runner *Runner) recordFailure() {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.ConsecutiveFailures++
}

func (runner *Runner) recordSuccess(result cycleResult) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.LastSuccess = runner.options.Now().UTC()
	runner.snapshot.ConsecutiveFailures = 0
	runner.snapshot.Batch = result.batch
	runner.snapshot.Saturated = result.saturated
}

func fatalError(err error) bool {
	return errors.Is(err, ErrInvalidConfiguration) ||
		errors.Is(err, ErrInvalidContract)
}

func failureKind(err error) string {
	switch {
	case errors.Is(err, ErrInvalidConfiguration):
		return "configuration"
	case errors.Is(err, ErrInvalidContract):
		return "contract"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, ErrDatabaseUnavailable):
		return "database"
	default:
		return "dependency"
	}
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

func boundedJitter(
	jitter func(time.Duration) time.Duration,
	maximum time.Duration,
) time.Duration {
	result := jitter(maximum)
	if result < 0 || result > maximum {
		return maximum
	}
	return result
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

func isNilDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
