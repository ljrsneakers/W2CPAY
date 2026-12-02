package webhookdispatcher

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

const completionReserve = time.Second

var defaultRetryDelays = [...]time.Duration{
	0,
	time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	time.Hour,
	6 * time.Hour,
	24 * time.Hour,
}

type RunnerOptions struct {
	PollInterval   time.Duration
	RunTimeout     time.Duration
	SendTimeout    time.Duration
	LeaseDuration  time.Duration
	BatchSize      int
	MaxConcurrency int
	InitialBackoff time.Duration
	StaleAfter     time.Duration
	RetryDelays    []time.Duration
	LeaseOwner     string
	Clock          Clock
	Jitter         func(time.Duration) time.Duration
	Logger         *slog.Logger
}

// Snapshot contains aggregate scheduler evidence only. It deliberately omits
// endpoints, payloads, identifiers and delivery errors.
type Snapshot struct {
	LastAttempt         time.Time
	LastSuccess         time.Time
	ConsecutiveFailures uint64
	Claimed             int
	Delivered           int
	RetryScheduled      int
	Terminal            int
	StaleLease          int
	Saturated           bool
}

type cycleResult struct {
	claimed        int
	delivered      int
	retryScheduled int
	terminal       int
	staleLease     int
	saturated      bool
}

type deliveryResult struct {
	delivered      int
	retryScheduled int
	terminal       int
	staleLease     int
	err            error
}

type Runner struct {
	repository Repository
	sender     Sender
	options    RunnerOptions

	initialDone chan struct{}
	initialOnce sync.Once
	runState    atomic.Uint32

	mu       sync.RWMutex
	snapshot Snapshot
}

func DefaultRetryDelays() []time.Duration {
	return append([]time.Duration(nil), defaultRetryDelays[:]...)
}

func NewRunner(
	repository Repository,
	sender Sender,
	options RunnerOptions,
) (*Runner, error) {
	if options.Clock == nil {
		options.Clock = systemClock{}
	}
	if options.Jitter == nil {
		options.Jitter = fullJitter
	}
	if len(options.RetryDelays) == 0 {
		options.RetryDelays = DefaultRetryDelays()
	} else {
		options.RetryDelays = append(
			[]time.Duration(nil),
			options.RetryDelays...,
		)
	}
	if options.LeaseOwner == "" {
		owner, err := newLeaseOwner()
		if err != nil {
			return nil, fmt.Errorf(
				"%w: generate lease owner",
				ErrInvalidConfiguration,
			)
		}
		options.LeaseOwner = owner
	}

	if isNilDependency(repository) ||
		isNilDependency(sender) ||
		isNilDependency(options.Clock) ||
		options.Logger == nil ||
		!validUUID(options.LeaseOwner) ||
		options.PollInterval < time.Second ||
		options.PollInterval > time.Minute ||
		options.RunTimeout < time.Second ||
		options.RunTimeout > 5*time.Minute ||
		options.SendTimeout < 100*time.Millisecond ||
		options.SendTimeout > 30*time.Second ||
		options.SendTimeout+completionReserve > options.RunTimeout ||
		options.LeaseDuration < 5*time.Second ||
		options.LeaseDuration > 5*time.Minute ||
		options.LeaseDuration < options.SendTimeout+completionReserve ||
		options.BatchSize < MinBatchSize ||
		options.BatchSize > MaxBatchSize ||
		options.MaxConcurrency < 1 ||
		options.MaxConcurrency > MaxConcurrency ||
		options.MaxConcurrency > options.BatchSize ||
		options.InitialBackoff < 100*time.Millisecond ||
		options.InitialBackoff > options.PollInterval ||
		options.StaleAfter < options.PollInterval+options.RunTimeout ||
		!validRetryDelays(options.RetryDelays) {
		return nil, ErrInvalidConfiguration
	}

	return &Runner{
		repository:  repository,
		sender:      sender,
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

// Run executes an immediate bounded cycle, then polls. Individual endpoint
// failures are durable delivery outcomes, not scheduler failures. Repository
// failures use jittered exponential backoff so a broken dependency cannot
// create a synchronized hot loop across Worker replicas.
func (runner *Runner) Run(ctx context.Context) error {
	if runner == nil ||
		isNilDependency(runner.repository) ||
		isNilDependency(runner.sender) ||
		ctx == nil {
		return ErrInvalidConfiguration
	}
	if !runner.runState.CompareAndSwap(0, 1) {
		return fmt.Errorf(
			"%w: webhook dispatcher runner is single-use",
			ErrInvalidConfiguration,
		)
	}
	defer runner.runState.Store(2)

	delay := time.Duration(0)
	backoff := runner.options.InitialBackoff
	for {
		if err := runner.options.Clock.Wait(ctx, delay); err != nil {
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
				return fmt.Errorf(
					"fatal webhook dispatcher cycle: %w",
					err,
				)
			}
			delay = boundedJitter(runner.options.Jitter, backoff)
			backoff = nextBackoff(backoff, runner.options.PollInterval)
			runner.options.Logger.Error(
				"webhook dispatcher cycle failed",
				slog.String("failure_kind", failureKind(err)),
				slog.Duration("retry_in", delay),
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
			delay = runner.options.PollInterval
		}
		runner.options.Logger.Info(
			"webhook dispatcher cycle completed",
			slog.Int("claimed_count", result.claimed),
			slog.Int("delivered_count", result.delivered),
			slog.Int("retry_scheduled_count", result.retryScheduled),
			slog.Int("terminal_count", result.terminal),
			slog.Int("stale_lease_count", result.staleLease),
			slog.Bool("saturated", result.saturated),
		)
	}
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
		return errors.New("webhook dispatcher has not completed successfully")
	}
	age := runner.options.Clock.Now().UTC().Sub(snapshot.LastSuccess)
	if age < 0 {
		return errors.New("webhook dispatcher success time is in the future")
	}
	if age > runner.options.StaleAfter {
		return errors.New("webhook dispatcher success is stale")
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

func (runner *Runner) runCycle(parent context.Context) (cycleResult, error) {
	startedAt := runner.options.Clock.Now().UTC().Round(0)
	runner.mu.Lock()
	runner.snapshot.LastAttempt = startedAt
	runner.mu.Unlock()

	ctx, cancel := context.WithTimeout(parent, runner.options.RunTimeout)
	defer cancel()
	if err := runner.repository.CheckBoundary(ctx); err != nil {
		return cycleResult{}, err
	}

	result := cycleResult{}
	remaining := runner.options.BatchSize
	for remaining > 0 {
		if !runner.hasCompletionTime(ctx) {
			return result, context.DeadlineExceeded
		}
		claimLimit := min(remaining, runner.options.MaxConcurrency)
		claims, err := runner.repository.Claim(
			ctx,
			ClaimRequest{
				LeaseOwner: runner.options.LeaseOwner,
				LeaseSeconds: int(
					(runner.options.LeaseDuration + time.Second - 1) /
						time.Second,
				),
				Limit: claimLimit,
			},
		)
		if err != nil {
			return result, err
		}
		if len(claims) > claimLimit ||
			!runner.validClaimBatch(claims) {
			return result, ErrInvalidContract
		}
		if len(claims) == 0 {
			break
		}

		result.claimed += len(claims)
		wave := runner.processClaims(ctx, claims)
		result.delivered += wave.delivered
		result.retryScheduled += wave.retryScheduled
		result.terminal += wave.terminal
		result.staleLease += wave.staleLease
		if wave.err != nil {
			return result, wave.err
		}

		remaining -= len(claims)
		if len(claims) < claimLimit {
			break
		}
	}
	result.saturated = result.claimed == runner.options.BatchSize
	return result, nil
}

func (runner *Runner) validClaimBatch(claims []Delivery) bool {
	now := runner.options.Clock.Now().UTC().Round(0)
	seen := make(map[string]struct{}, len(claims))
	maxAttempts := len(runner.options.RetryDelays) + 1
	for _, claim := range claims {
		if !claim.valid(
			runner.options.LeaseOwner,
			now,
			completionReserve,
			maxAttempts,
		) {
			return false
		}
		if _, duplicate := seen[claim.DeliveryID]; duplicate {
			return false
		}
		seen[claim.DeliveryID] = struct{}{}
	}
	return true
}

func (runner *Runner) processClaims(
	ctx context.Context,
	claims []Delivery,
) deliveryResult {
	results := make(chan deliveryResult, len(claims))
	var waitGroup sync.WaitGroup
	for _, claimedDelivery := range claims {
		claim := claimedDelivery
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			results <- runner.processClaim(ctx, claim)
		}()
	}
	waitGroup.Wait()
	close(results)

	combined := deliveryResult{}
	var failures []error
	for result := range results {
		combined.delivered += result.delivered
		combined.retryScheduled += result.retryScheduled
		combined.terminal += result.terminal
		combined.staleLease += result.staleLease
		if result.err != nil {
			failures = append(failures, result.err)
		}
	}
	combined.err = errors.Join(failures...)
	return combined
}

// processClaim performs exactly one network attempt and one fenced completion.
func (runner *Runner) processClaim(
	ctx context.Context,
	claim Delivery,
) deliveryResult {
	if ctx.Err() != nil {
		return deliveryResult{err: ctx.Err()}
	}
	now := runner.options.Clock.Now().UTC().Round(0)
	available := claim.Lease.ExpiresAt.Sub(now) - completionReserve
	if deadline, ok := ctx.Deadline(); ok {
		available = min(available, time.Until(deadline)-completionReserve)
	}
	if available <= 0 {
		return deliveryResult{staleLease: 1}
	}
	timeout := min(runner.options.SendTimeout, available)
	sendCtx, cancel := context.WithTimeout(ctx, timeout)
	sendResult, sendErr := safeSend(runner.sender, sendCtx, claim)
	cancel()

	if ctx.Err() != nil {
		// Do not attempt a completion while the Worker is shutting down. The
		// durable lease will expire and the stable DeliveryID makes replay safe.
		return deliveryResult{err: ctx.Err()}
	}
	if sendErr != nil {
		errorCode := "SENDER_UNAVAILABLE"
		if errors.Is(sendErr, context.DeadlineExceeded) {
			errorCode = "SEND_TIMEOUT"
		}
		sendResult = SendResult{
			Disposition: SendRetryable,
			ErrorCode:   errorCode,
		}
	}
	if !sendResult.valid() {
		return deliveryResult{err: ErrInvalidContract}
	}

	completion := runner.buildCompletion(claim, sendResult)
	completeResult, err := runner.repository.Complete(ctx, completion)
	if err != nil {
		return deliveryResult{err: err}
	}
	switch completeResult.Status {
	case CompletionStaleLease:
		return deliveryResult{staleLease: 1}
	case CompletionApplied:
		switch completion.Outcome {
		case CompletionDelivered:
			return deliveryResult{delivered: 1}
		case CompletionRetryable:
			return deliveryResult{retryScheduled: 1}
		case CompletionTerminal:
			return deliveryResult{terminal: 1}
		default:
			return deliveryResult{err: ErrInvalidContract}
		}
	default:
		return deliveryResult{err: ErrInvalidContract}
	}
}

func (runner *Runner) buildCompletion(
	claim Delivery,
	result SendResult,
) Completion {
	completedAt := runner.options.Clock.Now().UTC().Round(0)
	completion := Completion{
		DeliveryUUID:   claim.DeliveryUUID,
		DeliveryID:     claim.DeliveryID,
		OutboxEventID:  claim.OutboxEventID,
		AttemptCount:   claim.AttemptCount,
		Lease:          claim.Lease,
		HTTPStatus:     cloneInt(result.HTTPStatus),
		ErrorCode:      result.ErrorCode,
		ResponseDigest: append([]byte(nil), result.ResponseDigest...),
		ResponseBody:   result.ResponseBody,
		ResolvedIP:     result.ResolvedIP,
		RemoteIP:       result.RemoteIP,
		CompletedAt:    completedAt,
	}
	switch result.Disposition {
	case SendDelivered:
		completion.Outcome = CompletionDelivered
	case SendTerminal:
		completion.Outcome = CompletionTerminal
	case SendRetryable:
		if claim.AttemptCount > len(runner.options.RetryDelays) {
			completion.Outcome = CompletionTerminal
			completion.Exhausted = true
			return completion
		}
		completion.Outcome = CompletionRetryable
		delay := runner.options.RetryDelays[claim.AttemptCount-1]
		next := completedAt.Add(delay)
		completion.NextAttemptAt = &next
	}
	return completion
}

func (runner *Runner) hasCompletionTime(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	return !ok || time.Until(deadline) > completionReserve
}

func (runner *Runner) recordFailure() {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.ConsecutiveFailures++
}

func (runner *Runner) recordSuccess(result cycleResult) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	runner.snapshot.LastSuccess = runner.options.Clock.Now().UTC().Round(0)
	runner.snapshot.ConsecutiveFailures = 0
	runner.snapshot.Claimed = result.claimed
	runner.snapshot.Delivered = result.delivered
	runner.snapshot.RetryScheduled = result.retryScheduled
	runner.snapshot.Terminal = result.terminal
	runner.snapshot.StaleLease = result.staleLease
	runner.snapshot.Saturated = result.saturated
}

func (runner *Runner) markInitialDone() {
	runner.initialOnce.Do(func() { close(runner.initialDone) })
}

func validRetryDelays(delays []time.Duration) bool {
	if len(delays) < 1 || len(delays) > 16 {
		return false
	}
	previous := time.Duration(-1)
	for index, delay := range delays {
		if (index == 0 && delay != 0) ||
			(index > 0 && delay < time.Second) ||
			delay > 7*24*time.Hour ||
			delay <= previous {
			return false
		}
		previous = delay
	}
	return true
}

func safeSend(
	sender Sender,
	ctx context.Context,
	delivery Delivery,
) (
	result SendResult,
	err error,
) {
	defer func() {
		if recover() != nil {
			result = SendResult{}
			err = errors.New("webhook sender panic")
		}
	}()
	return sender.Send(ctx, delivery)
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
	case errors.Is(err, ErrRepositoryUnavailable):
		return "database"
	default:
		return "dependency"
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
	random, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(maximum)))
	if err != nil {
		return maximum / 2
	}
	return time.Duration(random.Int64())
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
		raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16],
	), nil
}

func cloneInt(value *int) *int {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) Wait(ctx context.Context, delay time.Duration) error {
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
