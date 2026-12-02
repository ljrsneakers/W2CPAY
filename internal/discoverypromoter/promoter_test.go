package discoverypromoter

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

type repositoryStub struct {
	claims, commits int
	result          commitResult
	err             error
}

func (r *repositoryStub) CheckBoundary(context.Context) error { return r.err }
func (r *repositoryStub) Claim(context.Context, string, time.Duration) (*claim, error) {
	r.claims++
	if r.err != nil {
		return nil, r.err
	}
	if r.result.Status == "" {
		return nil, nil
	}
	return &claim{ID: "01900000-0000-7000-8000-000000000001", AggregationID: "01900000-0000-7000-8000-000000000002", Generation: 1, ExpiresAt: time.Now().Add(time.Minute)}, nil
}
func (r *repositoryStub) Commit(context.Context, claim, string) (commitResult, error) {
	r.commits++
	return r.result, r.err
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
	if repo.claims < 1 || repo.commits != 0 {
		t.Fatalf("claims=%d commits=%d", repo.claims, repo.commits)
	}
}

func TestRunnerCommitsDatabaseOwnedClaim(t *testing.T) {
	through := int64(100)
	repo := &repositoryStub{result: commitResult{Status: "PROMOTED", Inserted: 2, Existing: 1, Through: &through}}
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
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	s := runner.Snapshot()
	if repo.commits != 1 || s.Inserted != 2 || s.Existing != 1 {
		t.Fatalf("commits=%d snapshot=%+v", repo.commits, s)
	}
}

func TestRunnerRejectsInvalidConfiguration(t *testing.T) {
	if _, err := NewRunner(nil, validOptions()); err != ErrInvalidConfiguration {
		t.Fatalf("error=%v", err)
	}
}

func TestRunnerRejectsTypedNilRepository(t *testing.T) {
	var repo *Repository
	if _, err := NewRunner(repo, validOptions()); err != ErrInvalidConfiguration {
		t.Fatalf("error=%v", err)
	}
}

func TestUUIDValidation(t *testing.T) {
	for _, value := range []string{"", "00000000-0000-0000-0000-000000000000", "01900000-0000-7000-0000-000000000001", "01900000-0000-7000-8000-00000000000Z"} {
		if validUUID(value) {
			t.Fatalf("accepted invalid UUID %q", value)
		}
	}
	if !validUUID("01900000-0000-7000-8000-000000000001") {
		t.Fatal("rejected canonical UUID")
	}
}

func TestClaimContractRejectsExpiredAndInvalidIdentity(t *testing.T) {
	now := time.Now()
	base := claim{ID: "01900000-0000-7000-8000-000000000001", AggregationID: "01900000-0000-7000-8000-000000000002", Generation: 1, ExpiresAt: now.Add(time.Second)}
	if err := validateClaim(base, now); err != nil {
		t.Fatal(err)
	}
	base.ExpiresAt = now
	if err := validateClaim(base, now); err != ErrInvalidContract {
		t.Fatalf("expiry error=%v", err)
	}
	base.ExpiresAt = now.Add(time.Second)
	base.AggregationID = "bad"
	if err := validateClaim(base, now); err != ErrInvalidContract {
		t.Fatalf("identity error=%v", err)
	}
}

func TestCommitContractIsFailClosed(t *testing.T) {
	zero := int64(0)
	negative := int64(-1)
	valid := commitResult{Status: "PROMOTED", Inserted: 1, Existing: 2, Through: &zero}
	if err := validateCommitResult(valid); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []commitResult{{Status: "COMMITTED"}, {Status: ""}, {Status: "PROMOTED", Inserted: -1, Through: &zero}, {Status: "PROMOTED", Existing: -1, Through: &zero}, {Status: "PROMOTED", Through: &negative}, {Status: "PROMOTED", Inserted: int64(^uint64(0) >> 1), Existing: 1, Through: &zero}, {Status: "PROMOTED"}, {Status: "BLOCKED", Through: &zero}, {Status: "BLOCKED", Inserted: 1}} {
		if err := validateCommitResult(bad); err != ErrInvalidContract {
			t.Fatalf("accepted %+v error=%v", bad, err)
		}
	}
	if err := validateCommitResult(commitResult{Status: "BLOCKED"}); err != nil {
		t.Fatal(err)
	}
}

func TestBlockedPromotionFailsReadiness(t *testing.T) {
	runner, err := NewRunner(&repositoryStub{}, validOptions())
	if err != nil {
		t.Fatal(err)
	}
	runner.mu.Lock()
	runner.snapshot = Snapshot{LastSuccess: time.Now(), Status: "BLOCKED", Blocked: 1}
	runner.mu.Unlock()
	if err := runner.Check(context.Background()); err == nil {
		t.Fatal("blocked promotion reported ready")
	}
}
