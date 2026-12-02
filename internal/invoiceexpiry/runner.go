package invoiceexpiry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
)

type Options struct {
	PollInterval, RunTimeout, InitialBackoff, StaleAfter time.Duration
	BatchSize                                            int
	Now                                                  func() time.Time
	Jitter                                               func(time.Duration) time.Duration
	Logger                                               *slog.Logger
}

// Snapshot is non-sensitive structured health evidence. It intentionally
// contains counters and timestamps only; invoice identifiers are not retained.
type Snapshot struct {
	LastAttempt         time.Time
	LastSuccess         time.Time
	ConsecutiveFailures uint64
	Batch               BatchResult
	Saturated           bool
}

type Runner struct {
	repository  Repository
	options     Options
	initial     chan struct{}
	initialOnce sync.Once
	runState    atomic.Uint32
	mu          sync.RWMutex
	snapshot    Snapshot
}

func NewRunner(repository Repository, options Options) (*Runner, error) {
	if nilish(repository) || options.Logger == nil ||
		options.PollInterval < time.Second || options.PollInterval > time.Minute ||
		options.RunTimeout < 100*time.Millisecond || options.RunTimeout > 30*time.Second ||
		options.RunTimeout > options.PollInterval ||
		options.InitialBackoff < 100*time.Millisecond ||
		options.InitialBackoff > options.PollInterval ||
		options.StaleAfter < options.PollInterval+options.RunTimeout ||
		options.BatchSize < MinBatchSize || options.BatchSize > MaxBatchSize {
		return nil, ErrInvalidConfiguration
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Jitter == nil {
		options.Jitter = func(maximum time.Duration) time.Duration {
			if maximum <= 0 {
				return 0
			}
			return time.Duration(rand.Int64N(int64(maximum)))
		}
	}
	return &Runner{
		repository: repository,
		options:    options,
		initial:    make(chan struct{}),
	}, nil
}

func (runner *Runner) InitialDone() <-chan struct{} {
	if runner == nil {
		return nil
	}
	return runner.initial
}

func (runner *Runner) Run(ctx context.Context) error {
	if runner == nil || ctx == nil || nilish(runner.repository) {
		return ErrInvalidConfiguration
	}
	if !runner.runState.CompareAndSwap(0, 1) {
		return fmt.Errorf("%w: runner is single-use", ErrInvalidConfiguration)
	}
	defer runner.runState.Store(2)

	delay, backoff := time.Duration(0), runner.options.InitialBackoff
	for {
		if err := wait(ctx, delay); err != nil {
			runner.markInitial()
			return nil
		}
		result, err := runner.cycle(ctx)
		if ctx.Err() != nil {
			runner.markInitial()
			return nil
		}
		if err != nil {
			runner.recordFailure()
			runner.markInitial()
			if errors.Is(err, ErrInvalidConfiguration) || errors.Is(err, ErrInvalidContract) {
				return fmt.Errorf("fatal invoice expiry cycle: %w", err)
			}
			delay = runner.options.Jitter(backoff)
			if delay < 0 || delay > backoff {
				delay = backoff
			}
			backoff = minDuration(backoff*2, runner.options.PollInterval)
			runner.options.Logger.Error(
				"invoice expiry cycle failed",
				slog.String("failure_kind", failureKind(err)),
				slog.Duration("retry_in", delay),
			)
			continue
		}

		saturated := result.Examined == runner.options.BatchSize
		runner.recordSuccess(result, saturated)
		runner.markInitial()
		backoff = runner.options.InitialBackoff
		if saturated {
			delay = runner.options.Jitter(backoff)
		} else {
			delay = runner.options.PollInterval
		}
		runner.options.Logger.Info(
			"invoice expiry cycle completed",
			slog.Int("examined_count", result.Examined),
			slog.Int("expired_count", result.Expired),
			slog.Int("contended_count", result.Contended),
			slog.Int("skipped_count", result.Skipped),
			slog.Bool("saturated", saturated),
		)
	}
}

func (runner *Runner) cycle(parent context.Context) (BatchResult, error) {
	runner.mu.Lock()
	runner.snapshot.LastAttempt = runner.options.Now().UTC()
	runner.mu.Unlock()

	ctx, cancel := context.WithTimeout(parent, runner.options.RunTimeout)
	defer cancel()
	if err := runner.repository.CheckBoundary(ctx); err != nil {
		return BatchResult{}, err
	}
	result, err := runner.repository.ExpireEligible(ctx, runner.options.BatchSize)
	if err != nil {
		return BatchResult{}, err
	}
	if !result.Valid(runner.options.BatchSize) {
		return BatchResult{}, ErrInvalidContract
	}
	return result, nil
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
		return errors.New("invoice expiry scheduler has not completed successfully")
	}
	age := runner.options.Now().UTC().Sub(snapshot.LastSuccess)
	if age < 0 {
		return errors.New("invoice expiry success time is in the future")
	}
	if age > runner.options.StaleAfter {
		return errors.New("invoice expiry success is stale")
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

func (runner *Runner) markInitial() {
	runner.initialOnce.Do(func() { close(runner.initial) })
}

func (runner *Runner) recordFailure() {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.ConsecutiveFailures++
}

func (runner *Runner) recordSuccess(result BatchResult, saturated bool) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.LastSuccess = runner.options.Now().UTC()
	runner.snapshot.ConsecutiveFailures = 0
	runner.snapshot.Batch = result
	runner.snapshot.Saturated = saturated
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
		return "timeout"
	case errors.Is(err, ErrDatabaseUnavailable):
		return "database"
	case errors.Is(err, ErrInvalidContract):
		return "contract"
	default:
		return "dependency"
	}
}

func minDuration(left, right time.Duration) time.Duration {
	if left < right {
		return left
	}
	return right
}

func nilish(value any) bool {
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
