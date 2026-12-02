package fulfillmenthold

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

type Snapshot struct {
	LastAttempt, LastSuccess time.Time
	ConsecutiveFailures      uint64
	Batch                    BatchResult
	Saturated                bool
}

type Runner struct {
	repository Repository
	options    Options
	initial    chan struct{}
	once       sync.Once
	runState   atomic.Uint32
	mu         sync.RWMutex
	snapshot   Snapshot
}

func NewRunner(repo Repository, o Options) (*Runner, error) {
	if nilish(repo) || o.PollInterval < time.Second || o.PollInterval > time.Minute ||
		o.RunTimeout < 100*time.Millisecond || o.RunTimeout > 30*time.Second ||
		o.RunTimeout > o.PollInterval || o.InitialBackoff < 100*time.Millisecond ||
		o.InitialBackoff > o.PollInterval || o.StaleAfter < o.PollInterval+o.RunTimeout ||
		o.BatchSize < MinBatchSize || o.BatchSize > MaxBatchSize || o.Logger == nil {
		return nil, ErrInvalidConfiguration
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Jitter == nil {
		o.Jitter = func(max time.Duration) time.Duration {
			if max <= 0 {
				return 0
			}
			return time.Duration(rand.Int64N(int64(max)))
		}
	}
	return &Runner{repository: repo, options: o, initial: make(chan struct{})}, nil
}

func (r *Runner) InitialDone() <-chan struct{} {
	if r == nil {
		return nil
	}
	return r.initial
}

func (r *Runner) Run(ctx context.Context) error {
	if r == nil || ctx == nil || nilish(r.repository) {
		return ErrInvalidConfiguration
	}
	if !r.runState.CompareAndSwap(0, 1) {
		return fmt.Errorf("%w: runner is single-use", ErrInvalidConfiguration)
	}
	defer r.runState.Store(2)
	delay, backoff := time.Duration(0), r.options.InitialBackoff
	for {
		if err := wait(ctx, delay); err != nil {
			r.markInitial()
			return nil
		}
		batch, err := r.cycle(ctx)
		r.markInitial()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			r.failure()
			if errors.Is(err, ErrInvalidConfiguration) || errors.Is(err, ErrInvalidContract) {
				return fmt.Errorf("fatal fulfillment hold cycle: %w", err)
			}
			delay = r.options.Jitter(backoff)
			if delay < 0 || delay > backoff {
				delay = backoff
			}
			backoff = min(backoff*2, r.options.PollInterval)
			r.options.Logger.Error("fulfillment hold timeout cycle failed", slog.String("failure_kind", failureKind(err)), slog.Duration("retry_in", delay))
			continue
		}
		saturated := batch.Examined == r.options.BatchSize
		r.success(batch, saturated)
		backoff = r.options.InitialBackoff
		if saturated {
			delay = r.options.Jitter(backoff)
		} else {
			delay = r.options.PollInterval
		}
		r.options.Logger.Info("fulfillment hold timeout cycle completed", slog.Int("examined_count", batch.Examined), slog.Int("manual_review_count", batch.Escalated), slog.Int("alerted_count", batch.Alerted), slog.Int("skipped_count", batch.Skipped), slog.Bool("saturated", saturated))
	}
}

func (r *Runner) cycle(parent context.Context) (BatchResult, error) {
	r.mu.Lock()
	r.snapshot.LastAttempt = r.options.Now().UTC()
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(parent, r.options.RunTimeout)
	defer cancel()
	if err := r.repository.CheckBoundary(ctx); err != nil {
		return BatchResult{}, err
	}
	b, err := r.repository.Escalate(ctx, r.options.BatchSize)
	if err != nil {
		return BatchResult{}, err
	}
	if !b.valid(r.options.BatchSize) {
		return BatchResult{}, ErrInvalidContract
	}
	return b, nil
}

func (r *Runner) Check(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s := r.Snapshot()
	if s.LastSuccess.IsZero() {
		return errors.New("fulfillment hold scheduler has not completed successfully")
	}
	age := r.options.Now().UTC().Sub(s.LastSuccess)
	if age < 0 {
		return errors.New("fulfillment hold success time is in the future")
	}
	if age > r.options.StaleAfter {
		return errors.New("fulfillment hold success is stale")
	}
	return nil
}
func (r *Runner) Snapshot() Snapshot {
	if r == nil {
		return Snapshot{}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snapshot
}
func (r *Runner) markInitial() { r.once.Do(func() { close(r.initial) }) }
func (r *Runner) failure()     { r.mu.Lock(); defer r.mu.Unlock(); r.snapshot.ConsecutiveFailures++ }
func (r *Runner) success(b BatchResult, saturated bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.snapshot.LastSuccess = r.options.Now().UTC()
	r.snapshot.ConsecutiveFailures = 0
	r.snapshot.Batch = b
	r.snapshot.Saturated = saturated
}
func wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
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
func nilish(v any) bool {
	if v == nil {
		return true
	}
	x := reflect.ValueOf(v)
	switch x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return x.IsNil()
	}
	return false
}
