package fulfillmenthold

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

type stubRepo struct {
	mu     sync.Mutex
	calls  int
	result BatchResult
}

func (s *stubRepo) CheckBoundary(context.Context) error { return nil }
func (s *stubRepo) Escalate(_ context.Context, limit int) (BatchResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.result, nil
}
func testOptions() Options {
	return Options{PollInterval: time.Second, RunTimeout: 100 * time.Millisecond, InitialBackoff: 100 * time.Millisecond, StaleAfter: 2 * time.Second, BatchSize: 10, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}
func TestRunnerEscalatesOnlyToReviewAndAlertCounters(t *testing.T) {
	repo := &stubRepo{result: BatchResult{Examined: 2, Escalated: 2, Alerted: 2}}
	r, err := NewRunner(repo, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	<-r.InitialDone()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	s := r.Snapshot()
	if s.Batch.Escalated != 2 || s.Batch.Alerted != 2 || s.LastSuccess.IsZero() {
		t.Fatalf("snapshot %#v", s)
	}
}
func TestRunnerRejectsImpossibleCounters(t *testing.T) {
	repo := &stubRepo{result: BatchResult{Examined: 1, Escalated: 1, Alerted: 2}}
	r, _ := NewRunner(repo, testOptions())
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := r.Run(ctx); err == nil {
		t.Fatal("expected fatal contract error")
	}
}
func TestCheckFailsBeforeSuccess(t *testing.T) {
	r, _ := NewRunner(&stubRepo{}, testOptions())
	if err := r.Check(context.Background()); err == nil {
		t.Fatal("expected unhealthy")
	}
}
