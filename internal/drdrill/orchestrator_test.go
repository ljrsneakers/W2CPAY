package drdrill

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeBackend struct {
	remaining int64
	stall     bool
	wrongRoot bool
}

func (f *fakeBackend) StageNext(context.Context, string, int) (BuildResult, error) {
	return BuildResult{Built: 1, Remaining: 0}, nil
}

func (f *fakeBackend) Mark(context.Context, Request) (MarkResult, error) {
	return MarkResult{RunID: "run", Disposition: "RESTORE_CANDIDATE", Generation: 2}, nil
}
func (f *fakeBackend) BuildNext(context.Context, string, int) (BuildResult, error) {
	if f.stall {
		return BuildResult{Remaining: f.remaining}, nil
	}
	if f.remaining > 0 {
		f.remaining--
	}
	return BuildResult{Built: 1, Remaining: f.remaining}, nil
}
func (f *fakeBackend) Finalize(context.Context, string) (FinalizeResult, error) {
	var d [32]byte
	d[0] = 1
	return FinalizeResult{RootID: "root", RootSHA256: d}, nil
}
func (f *fakeBackend) Verify(context.Context, string, [32]byte, [32]byte) (VerifyResult, error) {
	var d [32]byte
	if !f.wrongRoot {
		d[0] = 1
	}
	return VerifyResult{VerificationID: "verification", RootSHA256: d}, nil
}
func requestFixture() Request {
	var a, b, c, d [32]byte
	a[0] = 1
	b[0] = 2
	c[0] = 3
	d[0] = 4
	return Request{DrillID: "00000000-0000-7000-8000-000000000047", ExpectedDatabase: "w2cpay_dr_20260802", BackupID: "backup", MarkerReason: "independent isolated restore drill", MarkerEvidence: a, MarkerIdempotency: b, VerifierEvidence: c, VerifierIdempotency: d, BackupCompletedAt: time.Date(2026, 8, 2, 1, 0, 0, 0, time.UTC), RestoreStartedAt: time.Date(2026, 8, 2, 1, 1, 0, 0, time.UTC), MaximumRPOSeconds: 3600, MaximumRTOSeconds: 3600, ChunkSize: 100, StageBatch: 4, BuildBatch: 10, MaximumStageCycles: 10, MaximumBuildCycles: 10}
}
func TestRunCandidateOnly(t *testing.T) {
	b := &fakeBackend{remaining: 2}
	var phases []Phase
	r, e := Run(context.Background(), b, requestFixture(), func(p Progress) error {
		if p.ApprovalExecuted || p.ProductionTrafficStarted || p.CandidateDisposition != "RESTORE_CANDIDATE" {
			t.Fatal("escaped candidate")
		}
		phases = append(phases, p.Phase)
		return nil
	}, func() time.Time { return time.Date(2026, 8, 2, 1, 2, 0, 0, time.UTC) })
	if e != nil || r.BuildCycles != 2 || len(phases) != 4 {
		t.Fatalf("%+v %v %+v", r, e, phases)
	}
}
func TestRunFailsClosed(t *testing.T) {
	for _, b := range []*fakeBackend{{remaining: 2, stall: true}, {wrongRoot: true}} {
		_, e := Run(context.Background(), b, requestFixture(), nil, time.Now)
		if e == nil {
			t.Fatal("unsafe run accepted")
		}
	}
}
func TestRunProgressFailureStops(t *testing.T) {
	_, e := Run(context.Background(), &fakeBackend{}, requestFixture(), func(Progress) error { return errors.New("sink") }, time.Now)
	if e == nil {
		t.Fatal("progress loss accepted")
	}
}
func TestRunCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, &fakeBackend{}, requestFixture(), nil, time.Now); err == nil {
		t.Fatal("cancelled drill continued")
	}
}
