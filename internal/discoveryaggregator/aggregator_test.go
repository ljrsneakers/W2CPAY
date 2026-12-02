package discoveryaggregator

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

type repositoryStub struct {
	claims int
}

func (r *repositoryStub) CheckBoundary(context.Context) error { return nil }
func (r *repositoryStub) Claim(context.Context, string, time.Duration) (*claim, error) {
	r.claims++
	return nil, nil
}
func (r *repositoryStub) Commit(context.Context, claim, string) (commitResult, error) {
	return commitResult{}, ErrInvalidContract
}

func validOptions() Options {
	return Options{Interval: time.Second, RunTimeout: 100 * time.Millisecond, Lease: 5 * time.Second, StaleAfter: 2 * time.Second, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestRunnerCompletesSecretlessNoWorkCycle(t *testing.T) {
	repo := &repositoryStub{}
	runner, err := NewRunner(repo, validOptions())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()
	select {
	case <-runner.InitialDone():
	case <-time.After(2 * time.Second):
		t.Fatal("initial cycle timed out")
	}
	if err := runner.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if repo.claims < 1 {
		t.Fatal("repository was not claimed")
	}
}

func TestRunnerRejectsMissingRepository(t *testing.T) {
	if _, err := NewRunner(nil, validOptions()); err != ErrInvalidConfiguration {
		t.Fatalf("error=%v", err)
	}
}
