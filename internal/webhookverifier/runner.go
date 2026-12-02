package webhookverifier

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

var ErrNoAttempt = errors.New("no webhook verification attempt")

type Runner struct {
	Repository Repository
	Verifier   *Verifier
	Owner      string
	Lease      time.Duration
}

func (r Runner) RunOnce(ctx context.Context) (bool, error) {
	if r.Repository == nil || r.Verifier == nil || r.Owner == "" || r.Lease < time.Second {
		return false, errors.New("invalid verifier runner")
	}
	attempt, err := r.Repository.Claim(ctx, r.Owner, r.Lease)
	if errors.Is(err, ErrNoAttempt) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if attempt == nil {
		return false, errors.New("repository returned nil attempt")
	}
	evidence, err := r.Verifier.Verify(ctx, *attempt)
	for i := range attempt.Challenge {
		attempt.Challenge[i] = 0
	}
	if err != nil {
		ok, failErr := r.Repository.Fail(ctx, *attempt, failureCode(err))
		if failErr != nil {
			return true, errors.Join(err, failErr)
		}
		if !ok {
			return true, errors.New("verification failure fence rejected")
		}
		return true, nil
	}
	ok, err := r.Repository.Complete(ctx, evidence)
	if err != nil {
		return true, err
	}
	if !ok {
		return true, errors.New("verification completion fence rejected")
	}
	return true, nil
}

func failureCode(err error) string {
	if errors.Is(err, ErrUnsafeDestination) {
		return "UNSAFE_DESTINATION"
	}
	if errors.Is(err, ErrInvalidProof) {
		return "INVALID_PROOF"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "REQUEST_TIMEOUT"
	}
	return "NETWORK_FAILURE"
}

type SchedulerOptions struct {
	PollInterval, RunTimeout, LeaseDuration, StaleAfter time.Duration
	MaxConcurrency                                      int
	Logger                                              *slog.Logger
}
type Scheduler struct {
	repo        Repository
	verifier    *Verifier
	owner       string
	o           SchedulerOptions
	initial     chan struct{}
	once        sync.Once
	lastSuccess atomic.Int64
}

func NewScheduler(repo Repository, verifier *Verifier, owner string, o SchedulerOptions) (*Scheduler, error) {
	if repo == nil || verifier == nil || owner == "" || o.Logger == nil || o.PollInterval < time.Second || o.RunTimeout < time.Second || o.LeaseDuration <= o.RunTimeout || o.LeaseDuration > time.Minute || o.MaxConcurrency < 1 || o.MaxConcurrency > 16 || o.StaleAfter < o.PollInterval+o.RunTimeout {
		return nil, errors.New("invalid verification scheduler")
	}
	return &Scheduler{repo: repo, verifier: verifier, owner: owner, o: o, initial: make(chan struct{})}, nil
}
func (s *Scheduler) InitialDone() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.initial
}
func (s *Scheduler) Run(ctx context.Context) error {
	if s == nil || ctx == nil {
		return errors.New("invalid verification scheduler")
	}
	if err := s.cycle(ctx); err != nil {
		return err
	}
	s.once.Do(func() { close(s.initial) })
	t := time.NewTicker(s.o.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if err := s.cycle(ctx); err != nil {
				s.o.Logger.Error("webhook verification cycle failed", "error", err)
			}
		}
	}
}
func (s *Scheduler) cycle(ctx context.Context) error {
	runCtx, cancel := context.WithTimeout(ctx, s.o.RunTimeout)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, s.o.MaxConcurrency)
	for i := 0; i < s.o.MaxConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				worked, err := (Runner{Repository: s.repo, Verifier: s.verifier, Owner: s.owner, Lease: s.o.LeaseDuration}).RunOnce(runCtx)
				if err != nil {
					errs <- err
					return
				}
				if !worked {
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	var joined error
	for err := range errs {
		joined = errors.Join(joined, err)
	}
	if joined == nil {
		s.lastSuccess.Store(time.Now().UTC().UnixNano())
	}
	return joined
}
func (s *Scheduler) Check(context.Context) error {
	if s == nil {
		return errors.New("verification scheduler unavailable")
	}
	n := s.lastSuccess.Load()
	if n == 0 || time.Since(time.Unix(0, n)) > s.o.StaleAfter {
		return errors.New("webhook verification scheduler stale")
	}
	return nil
}
