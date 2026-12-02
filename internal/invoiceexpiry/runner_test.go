package invoiceexpiry

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

type stubRepository struct {
	mu       sync.Mutex
	result   BatchResult
	err      error
	boundary error
	calls    int
}

func (repository *stubRepository) CheckBoundary(context.Context) error {
	return repository.boundary
}

func (repository *stubRepository) ExpireEligible(
	context.Context,
	int,
) (BatchResult, error) {
	repository.mu.Lock()
	defer repository.mu.Unlock()
	repository.calls++
	return repository.result, repository.err
}

func invoiceExpiryTestOptions() Options {
	return Options{
		PollInterval:   time.Second,
		RunTimeout:     100 * time.Millisecond,
		InitialBackoff: 100 * time.Millisecond,
		StaleAfter:     2 * time.Second,
		BatchSize:      10,
		Logger: slog.New(slog.NewJSONHandler(
			io.Discard,
			nil,
		)),
	}
}

func TestRunnerRecordsStructuredExpiryHealth(t *testing.T) {
	repository := &stubRepository{result: BatchResult{
		Examined:  4,
		Expired:   2,
		Contended: 1,
		Skipped:   1,
	}}
	runner, err := NewRunner(repository, invoiceExpiryTestOptions())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()
	<-runner.InitialDone()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	snapshot := runner.Snapshot()
	if snapshot.LastAttempt.IsZero() || snapshot.LastSuccess.IsZero() ||
		snapshot.ConsecutiveFailures != 0 || snapshot.Batch != repository.result ||
		snapshot.Saturated {
		t.Fatalf("unexpected snapshot: %#v", snapshot)
	}
	if err := runner.Check(context.Background()); err != nil {
		t.Fatalf("healthy scheduler rejected: %v", err)
	}
}

func TestRunnerRejectsImpossibleDatabaseCounters(t *testing.T) {
	repository := &stubRepository{result: BatchResult{
		Examined: 1,
		Expired:  1,
		Skipped:  1,
	}}
	runner, err := NewRunner(repository, invoiceExpiryTestOptions())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := runner.Run(ctx); err == nil {
		t.Fatal("expected fatal database contract error")
	}
}

func TestRunnerHealthFailsBeforeSuccessAndAfterStaleness(t *testing.T) {
	now := time.Date(2026, 8, 4, 1, 2, 3, 0, time.UTC)
	options := invoiceExpiryTestOptions()
	options.Now = func() time.Time { return now }
	runner, err := NewRunner(&stubRepository{}, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("expected pre-success health failure")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()
	<-runner.InitialDone()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Second)
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("expected stale health failure")
	}
}

func TestNewRunnerRejectsUnsafeOptions(t *testing.T) {
	options := invoiceExpiryTestOptions()
	options.BatchSize = MaxBatchSize + 1
	if _, err := NewRunner(&stubRepository{}, options); err == nil {
		t.Fatal("expected invalid batch size")
	}
	options = invoiceExpiryTestOptions()
	options.Logger = nil
	if _, err := NewRunner(&stubRepository{}, options); err == nil {
		t.Fatal("expected missing logger rejection")
	}
}
