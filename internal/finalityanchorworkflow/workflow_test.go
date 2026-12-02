//go:build linux

package finalityanchorworkflow

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorartifact"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorjournal"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

type memoryArtifacts struct {
	mu       sync.Mutex
	values   map[string][]byte
	corrupt  bool
	wrongPut bool
	putErr   error
	onPut    func()
}

func (a *memoryArtifacts) Put(_ context.Context, raw []byte) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.onPut != nil {
		a.onPut()
	}
	if a.putErr != nil {
		return "", a.putErr
	}
	value := digest(raw)
	a.values[value] = append([]byte(nil), raw...)
	if a.wrongPut {
		return digest([]byte("wrong")), nil
	}
	return value, nil
}
func (a *memoryArtifacts) Get(_ context.Context, value string) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	raw, ok := a.values[value]
	if !ok {
		return nil, errors.New("missing")
	}
	copyRaw := append([]byte(nil), raw...)
	if a.corrupt && len(copyRaw) > 0 {
		copyRaw[0] ^= 1
	}
	return copyRaw, nil
}

type remoteMock struct {
	prepareRaw, finalRaw     []byte
	prepareCalls, finalCalls int
	err                      error
}

func (r *remoteMock) PrepareOrRecover(context.Context, []byte, string) ([]byte, error) {
	r.prepareCalls++
	if r.err != nil {
		return nil, r.err
	}
	return append([]byte(nil), r.prepareRaw...), nil
}
func (r *remoteMock) FinalizeOrRecover(context.Context, []byte, string) ([]byte, error) {
	r.finalCalls++
	if r.err != nil {
		return nil, r.err
	}
	return append([]byte(nil), r.finalRaw...), nil
}

type localMock struct {
	pendingRaw, finalRaw    []byte
	commitCalls, finalCalls int
	err                     error
	completionErr           error
	last                    *localCompletionMock
}

type localCompletionMock struct {
	mu          sync.Mutex
	raw         []byte
	artifactErr error
	held        bool
}

func newLocalCompletionMock(raw []byte, artifactErr error) *localCompletionMock {
	return &localCompletionMock{raw: append([]byte(nil), raw...), artifactErr: artifactErr, held: true}
}
func (c *localCompletionMock) Artifact() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.held {
		return nil, errors.New("completion released")
	}
	if c.artifactErr != nil {
		return nil, c.artifactErr
	}
	return append([]byte(nil), c.raw...), nil
}
func (c *localCompletionMock) Release() {
	c.mu.Lock()
	c.held = false
	c.mu.Unlock()
}
func (c *localCompletionMock) Held() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.held
}

func (l *localMock) CommitOrRecover(context.Context, []byte) (LocalCompletion, error) {
	l.commitCalls++
	if l.err != nil {
		return nil, l.err
	}
	l.last = newLocalCompletionMock(l.pendingRaw, l.completionErr)
	return l.last, nil
}
func (l *localMock) FinalizeOrRecover(context.Context, []byte) (LocalCompletion, error) {
	l.finalCalls++
	if l.err != nil {
		return nil, l.err
	}
	l.last = newLocalCompletionMock(l.finalRaw, l.completionErr)
	return l.last, nil
}

type builderMock struct {
	raw   []byte
	calls int
	err   error
}

func (b *builderMock) Build(context.Context, finalityanchorjournal.RecordV1, []byte, []byte) ([]byte, error) {
	b.calls++
	if b.err != nil {
		return nil, b.err
	}
	return append([]byte(nil), b.raw...), nil
}

type failingJournal struct {
	Journal
	fail          bool
	beforeAdvance func()
}

func (j *failingJournal) Advance(ctx context.Context, current, next finalityanchorjournal.RecordV1) (finalityanchorjournal.RecordV1, error) {
	if j.beforeAdvance != nil {
		j.beforeAdvance()
	}
	if j.fail {
		j.fail = false
		return finalityanchorjournal.RecordV1{}, errors.New("simulated crash boundary")
	}
	return j.Journal.Advance(ctx, current, next)
}

func workflowFixture(t *testing.T) (*finalityanchorjournal.Store, *memoryArtifacts, *remoteMock, *localMock, *builderMock, Config) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	artifacts := &memoryArtifacts{values: map[string][]byte{}}
	prepareRequest := []byte(`{"prepare":"request"}`)
	prepareRequestSHA, _ := artifacts.Put(context.Background(), prepareRequest)
	record, err := finalityanchorjournal.NewRecordV1("operation.primary", "idem.primary", "commit-bundle", digest([]byte("floor")), digest([]byte("checkpoint")), digest([]byte("handoff")), now)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	store, err := finalityanchorjournal.Create(filepath.Join(directory, "journal.json"), uint32(os.Getuid()), record)
	if err != nil {
		t.Fatal(err)
	}
	remote := &remoteMock{prepareRaw: []byte(`{"signed":"prepare"}`), finalRaw: []byte(`{"signed":"checkpoint"}`)}
	local := &localMock{pendingRaw: []byte(`{"floor":"pending"}`), finalRaw: []byte(`{"floor":"final"}`)}
	builder := &builderMock{raw: []byte(`{"finalize":"request"}`)}
	return store, artifacts, remote, local, builder, Config{PrepareRequestSHA256: prepareRequestSHA, Clock: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }}
}
func TestWorkflowFullLifecycleAndRestartAtEveryPhase(t *testing.T) {
	store, artifacts, remote, local, builder, config := workflowFixture(t)
	defer store.Close()
	expected := finalityanchorjournal.PhaseRemotePrepared
	for step := 0; step < 4; step++ {
		workflow, err := New(store, artifacts, remote, local, builder, config)
		if err != nil {
			t.Fatal(err)
		}
		record, done, err := workflow.Step(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if record.Phase != expected {
			t.Fatalf("phase=%s want=%s", record.Phase, expected)
		}
		if done != (expected == finalityanchorjournal.PhaseLocalFinalized) {
			t.Fatalf("done=%v", done)
		}
		switch expected {
		case finalityanchorjournal.PhaseRemotePrepared:
			expected = finalityanchorjournal.PhaseLocalCommitted
		case finalityanchorjournal.PhaseLocalCommitted:
			expected = finalityanchorjournal.PhaseRemoteFinalized
		case finalityanchorjournal.PhaseRemoteFinalized:
			expected = finalityanchorjournal.PhaseLocalFinalized
		}
	}
	workflow, _ := New(store, artifacts, remote, local, builder, config)
	record, err := workflow.Run(context.Background())
	if err != nil || record.Phase != finalityanchorjournal.PhaseLocalFinalized {
		t.Fatalf("terminal=%#v %v", record, err)
	}
	if remote.prepareCalls != 1 || remote.finalCalls != 1 || local.commitCalls != 1 || local.finalCalls != 1 || builder.calls != 1 {
		t.Fatal("unexpected phase calls")
	}
}

func TestWorkflowWithProtectedFilesystemArtifacts(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	artifactDirectory := filepath.Join(directory, "artifacts")
	if err := os.Mkdir(artifactDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	artifacts, err := finalityanchorartifact.Open(artifactDirectory, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer artifacts.Close()
	prepareRequestSHA, err := artifacts.Put(context.Background(), []byte(`{"prepare":"request"}`))
	if err != nil {
		t.Fatal(err)
	}
	record, err := finalityanchorjournal.NewRecordV1("operation.filesystem", "idem.filesystem", "commit-bundle", digest([]byte("floor")), digest([]byte("checkpoint")), digest([]byte("handoff")), now)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := finalityanchorjournal.Create(filepath.Join(directory, "journal.json"), uint32(os.Getuid()), record)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	remote := &remoteMock{prepareRaw: []byte(`{"signed":"prepare"}`), finalRaw: []byte(`{"signed":"checkpoint"}`)}
	local := &localMock{pendingRaw: []byte(`{"floor":"pending"}`), finalRaw: []byte(`{"floor":"final"}`)}
	builder := &builderMock{raw: []byte(`{"finalize":"request"}`)}
	workflow, err := New(journal, artifacts, remote, local, builder, Config{PrepareRequestSHA256: prepareRequestSHA, Clock: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }})
	if err != nil {
		t.Fatal(err)
	}
	final, err := workflow.Run(context.Background())
	if err != nil || final.Phase != finalityanchorjournal.PhaseLocalFinalized {
		t.Fatalf("final=%#v err=%v", final, err)
	}
	for _, value := range []string{final.PrepareSHA256, final.PendingFloorSHA256, final.NextCheckpointSHA256, final.FinalizedFloorSHA256} {
		if _, err := artifacts.Get(context.Background(), value); err != nil {
			t.Fatalf("artifact %s: %v", value, err)
		}
	}
}
func TestWorkflowCrashAfterEffectBeforeJournalAdvanceRecovers(t *testing.T) {
	store, artifacts, remote, local, builder, config := workflowFixture(t)
	defer store.Close()
	journal := &failingJournal{Journal: store, fail: true}
	workflow, _ := New(journal, artifacts, remote, local, builder, config)
	if _, _, err := workflow.Step(context.Background()); ClassOf(err) != FailureJournal {
		t.Fatalf("first boundary=%v", err)
	}
	record, err := workflow.Run(context.Background())
	if err != nil || record.Phase != finalityanchorjournal.PhaseLocalFinalized {
		t.Fatalf("recovery=%#v %v", record, err)
	}
	if remote.prepareCalls != 2 {
		t.Fatalf("prepare recovery calls=%d", remote.prepareCalls)
	}
}
func TestWorkflowFailuresAndManualTerminal(t *testing.T) {
	store, artifacts, remote, local, builder, config := workflowFixture(t)
	defer store.Close()
	if _, err := New(nil, artifacts, remote, local, builder, config); ClassOf(err) != FailureConfig {
		t.Fatal("nil journal accepted")
	}
	workflow, _ := New(store, artifacts, remote, local, builder, config)
	artifacts.corrupt = true
	if _, _, err := workflow.Step(context.Background()); ClassOf(err) != FailureArtifact {
		t.Fatalf("corrupt=%v", err)
	}
	artifacts.corrupt = false
	remote.err = errors.New("remote")
	if _, _, err := workflow.Step(context.Background()); ClassOf(err) != FailureRemote {
		t.Fatalf("remote=%v", err)
	}
	remote.err = nil
	current, _ := store.Load(context.Background())
	manual, _ := finalityanchorjournal.Next(current, finalityanchorjournal.PhaseManualReview, "", "ANCHOR_RECOVERY_CONFLICT", time.Now())
	if _, err := store.Advance(context.Background(), current, manual); err != nil {
		t.Fatal(err)
	}
	record, done, err := workflow.Step(context.Background())
	if err != nil || !done || record.Phase != finalityanchorjournal.PhaseManualReview {
		t.Fatalf("manual=%#v %v", record, err)
	}
	if _, err = workflow.Run(nil); ClassOf(err) != FailureConfig {
		t.Fatal("nil context accepted")
	}
	if FailureConfig.ExitCode() != 163 || FailureArtifact.ExitCode() != 164 || FailureRemote.ExitCode() != 165 || FailureLocal.ExitCode() != 166 || FailureJournal.ExitCode() != 167 || FailureTerminal.ExitCode() != 168 {
		t.Fatal("unstable exits")
	}
}
func TestWorkflowLocalBuilderAndArtifactPutFailures(t *testing.T) {
	store, artifacts, remote, local, builder, config := workflowFixture(t)
	defer store.Close()
	workflow, _ := New(store, artifacts, remote, local, builder, config)
	if _, _, err := workflow.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	local.err = errors.New("local down")
	if _, _, err := workflow.Step(context.Background()); ClassOf(err) != FailureLocal {
		t.Fatalf("local commit=%v", err)
	}
	local.err = nil
	if _, _, err := workflow.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	builder.err = errors.New("builder")
	if _, _, err := workflow.Step(context.Background()); ClassOf(err) != FailureConfig {
		t.Fatalf("builder=%v", err)
	}
	builder.err = nil
	remote.err = errors.New("remote finalize")
	if _, _, err := workflow.Step(context.Background()); ClassOf(err) != FailureRemote {
		t.Fatalf("remote finalize=%v", err)
	}
	remote.err = nil
	if _, _, err := workflow.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	local.err = errors.New("local finalize")
	if _, _, err := workflow.Step(context.Background()); ClassOf(err) != FailureLocal {
		t.Fatalf("local finalize=%v", err)
	}
	local.err = nil
	artifacts.wrongPut = true
	if _, _, err := workflow.Step(context.Background()); ClassOf(err) != FailureArtifact {
		t.Fatalf("artifact put=%v", err)
	}
	if local.last == nil || local.last.Held() {
		t.Fatal("local completion remained held after artifact failure")
	}
}

func TestWorkflowLocalCompletionCoversPutAndJournalAndReleasesOnEveryExit(t *testing.T) {
	testCases := []struct {
		name        string
		configure   func(*Workflow, *memoryArtifacts, *failingJournal, *localMock)
		wantClass   FailureClass
		wantPanic   bool
		wantPut     bool
		wantAdvance bool
	}{
		{name: "success", wantPut: true, wantAdvance: true},
		{name: "journal-error", configure: func(_ *Workflow, _ *memoryArtifacts, journal *failingJournal, _ *localMock) { journal.fail = true }, wantClass: FailureJournal, wantPut: true, wantAdvance: true},
		{name: "artifact-put-error", configure: func(_ *Workflow, artifacts *memoryArtifacts, _ *failingJournal, _ *localMock) {
			artifacts.putErr = errors.New("put failed")
		}, wantClass: FailureArtifact, wantPut: true},
		{name: "fault-hook-panic", configure: func(workflow *Workflow, _ *memoryArtifacts, _ *failingJournal, local *localMock) {
			workflow.faultHook = func(phase finalityanchorjournal.Phase) {
				if phase != finalityanchorjournal.PhaseLocalCommitted || local.last == nil || !local.last.Held() {
					panic("completion not held at fault hook")
				}
				panic("injected fault")
			}
		}, wantPanic: true, wantPut: true},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			store, artifacts, remote, local, builder, config := workflowFixture(t)
			defer store.Close()
			workflow, err := New(store, artifacts, remote, local, builder, config)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = workflow.Step(context.Background()); err != nil {
				t.Fatal(err)
			}
			journal := &failingJournal{Journal: store}
			workflow, err = New(journal, artifacts, remote, local, builder, config)
			if err != nil {
				t.Fatal(err)
			}
			putObserved := false
			advanceObserved := false
			artifacts.onPut = func() {
				if local.last == nil || !local.last.Held() {
					t.Error("completion not held during artifact Put")
				}
				putObserved = true
			}
			journal.beforeAdvance = func() {
				if local.last == nil || !local.last.Held() {
					t.Error("completion not held during Journal Advance")
				}
				advanceObserved = true
			}
			if test.configure != nil {
				test.configure(workflow, artifacts, journal, local)
			}
			var stepErr error
			panicked := false
			func() {
				defer func() { panicked = recover() != nil }()
				_, _, stepErr = workflow.Step(context.Background())
			}()
			if panicked != test.wantPanic {
				t.Fatalf("panicked=%v want=%v", panicked, test.wantPanic)
			}
			if !test.wantPanic {
				if test.wantClass == "" && stepErr != nil {
					t.Fatalf("success err=%v", stepErr)
				}
				if test.wantClass != "" && ClassOf(stepErr) != test.wantClass {
					t.Fatalf("class=%s err=%v want=%s", ClassOf(stepErr), stepErr, test.wantClass)
				}
			}
			if putObserved != test.wantPut || advanceObserved != test.wantAdvance {
				t.Fatalf("put=%v advance=%v", putObserved, advanceObserved)
			}
			if local.last == nil || local.last.Held() {
				t.Fatal("local completion not released on exit")
			}
		})
	}
}

func TestWorkflowLocalFinalizeCompletionCoversPutAndJournal(t *testing.T) {
	store, artifacts, remote, local, builder, config := workflowFixture(t)
	defer store.Close()
	workflow, err := New(store, artifacts, remote, local, builder, config)
	if err != nil {
		t.Fatal(err)
	}
	for step := 0; step < 3; step++ {
		if _, _, err = workflow.Step(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	journal := &failingJournal{Journal: store}
	workflow, err = New(journal, artifacts, remote, local, builder, config)
	if err != nil {
		t.Fatal(err)
	}
	putObserved := false
	advanceObserved := false
	artifacts.onPut = func() {
		if local.last == nil || !local.last.Held() {
			t.Error("finalize completion not held during artifact Put")
		}
		putObserved = true
	}
	journal.beforeAdvance = func() {
		if local.last == nil || !local.last.Held() {
			t.Error("finalize completion not held during Journal Advance")
		}
		advanceObserved = true
	}
	record, done, err := workflow.Step(context.Background())
	if err != nil || !done || record.Phase != finalityanchorjournal.PhaseLocalFinalized {
		t.Fatalf("record=%#v done=%v err=%v", record, done, err)
	}
	if !putObserved || !advanceObserved || local.last == nil || local.last.Held() {
		t.Fatalf("put=%v advance=%v held=%v", putObserved, advanceObserved, local.last != nil && local.last.Held())
	}
}

type floorLeaseCompletion struct {
	raw   []byte
	lease *finalitytrustfloor.V5ReadLease
}

func (c *floorLeaseCompletion) Artifact() ([]byte, error) {
	return append([]byte(nil), c.raw...), nil
}
func (c *floorLeaseCompletion) Release() { c.lease.Release() }

type floorLeaseLocal struct {
	store *finalitytrustfloor.Store
	raw   []byte
}

func (l floorLeaseLocal) CommitOrRecover(ctx context.Context, _ []byte) (LocalCompletion, error) {
	lease, err := l.store.LeaseExactV5(ctx, l.raw)
	if err != nil {
		return nil, err
	}
	return &floorLeaseCompletion{raw: append([]byte(nil), l.raw...), lease: lease}, nil
}
func (floorLeaseLocal) FinalizeOrRecover(context.Context, []byte) (LocalCompletion, error) {
	return nil, errors.New("unexpected finalize")
}

type advanceBarrierJournal struct {
	Journal
	entered     chan struct{}
	release     chan struct{}
	afterInner  chan struct{}
	allowReturn chan struct{}
	returned    chan struct{}
}

func (j *advanceBarrierJournal) Advance(ctx context.Context, current, next finalityanchorjournal.RecordV1) (finalityanchorjournal.RecordV1, error) {
	close(j.entered)
	select {
	case <-ctx.Done():
		return finalityanchorjournal.RecordV1{}, ctx.Err()
	case <-j.release:
	}
	record, err := j.Journal.Advance(ctx, current, next)
	close(j.afterInner)
	select {
	case <-ctx.Done():
		return finalityanchorjournal.RecordV1{}, ctx.Err()
	case <-j.allowReturn:
	}
	close(j.returned)
	return record, err
}

func TestWorkflowRealFloorWriterBlockedThroughJournalAdvance(t *testing.T) {
	store, artifacts, remote, _, builder, config := workflowFixture(t)
	defer store.Close()
	bootstrap, err := New(store, artifacts, remote, &localMock{}, builder, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = bootstrap.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	state := finalitytrustfloor.StateV5{
		Schema: finalitytrustfloor.SchemaV5, RootSHA256: digest([]byte("floor-root")), EmergencyRootSHA256: digest([]byte("floor-emergency")),
		MinimumBundleSequence: 1, CurrentBundleSHA256: digest([]byte("floor-bundle")), CurrentRotationSHA256: strings.Repeat("0", 64),
		CurrentRevocationSHA256: strings.Repeat("0", 64), RevokedTargets: []finalitytrustfloor.RevokedTargetV3{}, ConsumedHandoffs: []finalitytrustfloor.ConsumedHandoffV4{},
		AnchorEpoch: 1, AnchorCheckpointSHA256: digest([]byte("floor-checkpoint")), PendingPrepareSHA256: strings.Repeat("0", 64),
	}
	floorRaw, err := finalitytrustfloor.CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err = os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	floorPath := filepath.Join(directory, "floor.json")
	if err = os.WriteFile(floorPath, floorRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	leaseStore, err := finalitytrustfloor.Open(floorPath, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer leaseStore.Close()
	writerStore, err := finalitytrustfloor.Open(floorPath, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer writerStore.Close()
	barrier := &advanceBarrierJournal{Journal: store, entered: make(chan struct{}), release: make(chan struct{}), afterInner: make(chan struct{}), allowReturn: make(chan struct{}), returned: make(chan struct{})}
	workflow, err := New(barrier, artifacts, remote, floorLeaseLocal{store: leaseStore, raw: floorRaw}, builder, config)
	if err != nil {
		t.Fatal(err)
	}
	stepResult := make(chan error, 1)
	go func() {
		_, _, stepErr := workflow.Step(context.Background())
		stepResult <- stepErr
	}()
	select {
	case <-barrier.entered:
	case <-time.After(time.Second):
		t.Fatal("workflow did not reach Journal Advance")
	}
	type writerOutcome struct {
		err          error
		afterAdvance bool
	}
	writerResult := make(chan writerOutcome, 1)
	writerContext, cancelWriter := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelWriter()
	go func() {
		_, _, writerErr := writerStore.CommitAnchoredV5(writerContext, state, nil, "", nil, nil, nil, "", nil, nil, nil, "commit-bundle", "test")
		afterAdvance := false
		select {
		case <-barrier.returned:
			afterAdvance = true
		default:
		}
		writerResult <- writerOutcome{err: writerErr, afterAdvance: afterAdvance}
	}()
	select {
	case outcome := <-writerResult:
		t.Fatalf("Floor writer crossed Journal Advance barrier: %v", outcome.err)
	case <-time.After(50 * time.Millisecond):
	}
	close(barrier.release)
	select {
	case <-barrier.afterInner:
	case <-time.After(time.Second):
		t.Fatal("inner Journal Advance did not finish")
	}
	select {
	case outcome := <-writerResult:
		t.Fatalf("Floor writer acquired before Journal Advance returned: %v", outcome.err)
	case <-time.After(50 * time.Millisecond):
	}
	close(barrier.allowReturn)
	select {
	case err = <-stepResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("workflow did not leave Journal Advance")
	}
	select {
	case <-barrier.returned:
	default:
		t.Fatal("workflow returned before Journal Advance")
	}
	select {
	case outcome := <-writerResult:
		if !outcome.afterAdvance {
			t.Fatalf("Floor writer acquired before Journal Advance returned: %v", outcome.err)
		}
	case <-time.After(time.Second):
		t.Fatal("Floor writer remained blocked after Journal Advance returned")
	}
}

type durableProcessEffects struct{ directory string }

func (d *durableProcessEffects) effect(name, result string) ([]byte, error) {
	attempts, err := os.OpenFile(filepath.Join(d.directory, name+".attempts"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err = attempts.WriteString("attempt\n"); err == nil {
		err = attempts.Sync()
	}
	if closeErr := attempts.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	path := filepath.Join(d.directory, name+".effect")
	if raw, readErr := os.ReadFile(path); readErr == nil {
		return raw, nil
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return os.ReadFile(path)
		}
		return nil, err
	}
	raw := []byte(result)
	_, writeErr := file.Write(raw)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil {
		return nil, writeErr
	}
	if syncErr != nil {
		return nil, syncErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return raw, nil
}
func (d *durableProcessEffects) PrepareOrRecover(context.Context, []byte, string) ([]byte, error) {
	return d.effect("remote-prepare", `{"signed":"prepare"}`)
}
func (d *durableProcessEffects) FinalizeOrRecover(context.Context, []byte, string) ([]byte, error) {
	return d.effect("remote-finalize", `{"signed":"checkpoint"}`)
}
func (d *durableProcessEffects) CommitOrRecover(context.Context, []byte) ([]byte, error) {
	return d.effect("local-commit", `{"floor":"pending"}`)
}
func (d *durableProcessEffects) LocalFinalizeOrRecover(context.Context, []byte) ([]byte, error) {
	return d.effect("local-finalize", `{"floor":"final"}`)
}

type durableLocal struct{ effects *durableProcessEffects }

func (d durableLocal) CommitOrRecover(ctx context.Context, raw []byte) (LocalCompletion, error) {
	result, err := d.effects.CommitOrRecover(ctx, raw)
	if err != nil {
		return nil, err
	}
	return newLocalCompletionMock(result, nil), nil
}
func (d durableLocal) FinalizeOrRecover(context.Context, []byte) (LocalCompletion, error) {
	result, err := d.effects.effect("local-finalize", `{"floor":"final"}`)
	if err != nil {
		return nil, err
	}
	return newLocalCompletionMock(result, nil), nil
}

func TestWorkflowProcessCrashHelper(t *testing.T) {
	if os.Getenv("W2CPAY_WORKFLOW_HELPER") != "1" {
		return
	}
	directory := os.Getenv("W2CPAY_WORKFLOW_DIR")
	journal, err := finalityanchorjournal.Open(filepath.Join(directory, "journal.json"), uint32(os.Getuid()))
	if err != nil {
		os.Exit(70)
	}
	defer journal.Close()
	artifacts, err := finalityanchorartifact.Open(filepath.Join(directory, "artifacts"), uint32(os.Getuid()))
	if err != nil {
		os.Exit(71)
	}
	defer artifacts.Close()
	effects := &durableProcessEffects{directory: directory}
	workflow, err := New(journal, artifacts, effects, durableLocal{effects}, &builderMock{raw: []byte(`{"finalize":"request"}`)}, Config{PrepareRequestSHA256: os.Getenv("W2CPAY_WORKFLOW_PREPARE"), Clock: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }})
	if err != nil {
		os.Exit(72)
	}
	point := finalityanchorjournal.Phase(os.Getenv("W2CPAY_WORKFLOW_POINT"))
	if point != "" {
		workflow.faultHook = func(phase finalityanchorjournal.Phase) {
			if phase == point {
				os.Exit(77)
			}
		}
	}
	record, err := workflow.Run(context.Background())
	if err != nil || record.Phase != finalityanchorjournal.PhaseLocalFinalized {
		os.Exit(73)
	}
}

func TestProcessCrashAtEveryEffectJournalBoundary(t *testing.T) {
	cases := []struct {
		phase  finalityanchorjournal.Phase
		effect string
	}{
		{finalityanchorjournal.PhaseRemotePrepared, "remote-prepare"},
		{finalityanchorjournal.PhaseLocalCommitted, "local-commit"},
		{finalityanchorjournal.PhaseRemoteFinalized, "remote-finalize"},
		{finalityanchorjournal.PhaseLocalFinalized, "local-finalize"},
	}
	for _, test := range cases {
		t.Run(string(test.phase), func(t *testing.T) {
			directory := t.TempDir()
			if err := os.Chmod(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			artifactDirectory := filepath.Join(directory, "artifacts")
			if err := os.Mkdir(artifactDirectory, 0o700); err != nil {
				t.Fatal(err)
			}
			artifacts, err := finalityanchorartifact.Open(artifactDirectory, uint32(os.Getuid()))
			if err != nil {
				t.Fatal(err)
			}
			prepareSHA, err := artifacts.Put(context.Background(), []byte(`{"prepare":"request"}`))
			if err != nil {
				t.Fatal(err)
			}
			_ = artifacts.Close()
			now := time.Now().UTC().Truncate(time.Microsecond)
			record, err := finalityanchorjournal.NewRecordV1("operation.process", "idem.process", "commit-bundle", digest([]byte("floor")), digest([]byte("checkpoint")), digest([]byte("handoff")), now)
			if err != nil {
				t.Fatal(err)
			}
			journal, err := finalityanchorjournal.Create(filepath.Join(directory, "journal.json"), uint32(os.Getuid()), record)
			if err != nil {
				t.Fatal(err)
			}
			_ = journal.Close()
			run := func(point string) error {
				command := exec.Command(os.Args[0], "-test.run=^TestWorkflowProcessCrashHelper$")
				command.Env = append(os.Environ(), "W2CPAY_WORKFLOW_HELPER=1", "W2CPAY_WORKFLOW_DIR="+directory, "W2CPAY_WORKFLOW_PREPARE="+prepareSHA, "W2CPAY_WORKFLOW_POINT="+point)
				return command.Run()
			}
			err = run(string(test.phase))
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 77 {
				t.Fatalf("crash process: %v", err)
			}
			if err = run(""); err != nil {
				t.Fatalf("restart process: %v", err)
			}
			journal, err = finalityanchorjournal.Open(filepath.Join(directory, "journal.json"), uint32(os.Getuid()))
			if err != nil {
				t.Fatal(err)
			}
			final, err := journal.Load(context.Background())
			_ = journal.Close()
			if err != nil || final.Phase != finalityanchorjournal.PhaseLocalFinalized {
				t.Fatalf("final=%#v %v", final, err)
			}
			attempts, err := os.ReadFile(filepath.Join(directory, test.effect+".attempts"))
			if err != nil || strings.Count(string(attempts), "attempt\n") != 2 {
				t.Fatalf("recovery attempts=%q err=%v", attempts, err)
			}
			for _, name := range []string{"remote-prepare", "local-commit", "remote-finalize", "local-finalize"} {
				if _, err := os.Stat(filepath.Join(directory, name+".effect")); err != nil {
					t.Fatalf("missing %s: %v", name, err)
				}
			}
		})
	}
}
