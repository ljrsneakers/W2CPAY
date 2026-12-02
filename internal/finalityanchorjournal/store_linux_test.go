//go:build linux

package finalityanchorjournal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func jdigest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}
func journalFixture(t *testing.T) (string, RecordV1, time.Time) {
	t.Helper()
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	record, err := NewRecordV1("operation.primary", "idem.primary", "commit-bundle", jdigest("floor"), jdigest("checkpoint"), jdigest("handoff"), now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := CanonicalRecordV1(record)
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "journal.json")
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, record, now
}
func openJournal(t *testing.T, path string, now time.Time) *Store {
	t.Helper()
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	store.clock = func() time.Time { return now }
	return store
}
func TestJournalFullMonotonicLifecycleAndReload(t *testing.T) {
	path, current, now := journalFixture(t)
	store := openJournal(t, path, now)
	defer store.Close()
	loaded, err := store.Load(context.Background())
	if err != nil || !recordEqual(loaded, current) {
		t.Fatalf("load=%#v %v", loaded, err)
	}
	steps := []struct {
		phase  Phase
		digest string
	}{{PhaseRemotePrepared, jdigest("prepare")}, {PhaseLocalCommitted, jdigest("pending-floor")}, {PhaseRemoteFinalized, jdigest("next-checkpoint")}, {PhaseLocalFinalized, jdigest("final-floor")}}
	for _, step := range steps {
		next, err := Next(current, step.phase, step.digest, "", now)
		if err != nil {
			t.Fatal(err)
		}
		advanced, err := store.Advance(context.Background(), current, next)
		if err != nil || !recordEqual(advanced, next) {
			t.Fatalf("advance %s=%v", step.phase, err)
		}
		current = next
	}
	if _, err = Next(current, PhaseManualReview, "", "late", now); ClassOf(err) != FailureTransition {
		t.Fatal("terminal advanced")
	}
	_ = store.Close()
	store = openJournal(t, path, now)
	defer store.Close()
	loaded, err = store.Load(context.Background())
	if err != nil || loaded.Phase != PhaseLocalFinalized || loaded.Sequence != 5 {
		t.Fatalf("reload=%#v %v", loaded, err)
	}
}
func TestJournalConflictSkipManualAndCanonical(t *testing.T) {
	path, current, now := journalFixture(t)
	store := openJournal(t, path, now)
	defer store.Close()
	prepared, _ := Next(current, PhaseRemotePrepared, jdigest("prepare"), "", now)
	if _, err := store.Advance(context.Background(), current, prepared); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Advance(context.Background(), current, prepared); ClassOf(err) != FailureConflict {
		t.Fatalf("stale=%v", err)
	}
	if _, err := Next(prepared, PhaseRemoteFinalized, jdigest("next"), "", now); ClassOf(err) != FailureTransition {
		t.Fatal("skip accepted")
	}
	manual, err := Next(prepared, PhaseManualReview, "", "ANCHOR_RECOVERY_CONFLICT", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Advance(context.Background(), prepared, manual); err != nil {
		t.Fatal(err)
	}
	if _, err = Next(manual, PhaseLocalCommitted, jdigest("pending"), "", now); ClassOf(err) != FailureTransition {
		t.Fatal("manual escaped")
	}
	raw, _ := CanonicalRecordV1(manual)
	if _, err = ParseCanonicalRecordV1(append(raw, '\n')); ClassOf(err) != FailureRecord {
		t.Fatal("noncanonical accepted")
	}
	var decoded map[string]any
	_ = json.Unmarshal(raw, &decoded)
	decoded["record_sha256"] = jdigest("tampered")
	raw, _ = json.Marshal(decoded)
	if _, err = ParseCanonicalRecordV1(raw); ClassOf(err) != FailureRecord {
		t.Fatal("bad self hash accepted")
	}
}
func TestJournalCrashTempCleanupAndConcurrentCAS(t *testing.T) {
	path, current, now := journalFixture(t)
	prepared, _ := Next(current, PhaseRemotePrepared, jdigest("prepare"), "", now)
	raw, _ := CanonicalRecordV1(prepared)
	if err := os.WriteFile(path+".next", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store := openJournal(t, path, now)
	if _, err := store.Advance(context.Background(), current, prepared); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	if _, err := os.Stat(path + ".next"); !os.IsNotExist(err) {
		t.Fatalf("temp remains=%v", err)
	}
	local, _ := Next(prepared, PhaseLocalCommitted, jdigest("pending"), "", now)
	stores := []*Store{openJournal(t, path, now), openJournal(t, path, now)}
	defer stores[0].Close()
	defer stores[1].Close()
	start := make(chan struct{})
	results := make(chan error, 2)
	var ready sync.WaitGroup
	ready.Add(2)
	for _, candidate := range stores {
		go func(s *Store) {
			ready.Done()
			<-start
			_, err := s.Advance(context.Background(), prepared, local)
			results <- err
		}(candidate)
	}
	ready.Wait()
	close(start)
	success, conflict := 0, 0
	for i := 0; i < 2; i++ {
		err := <-results
		if err == nil {
			success++
		} else if ClassOf(err) == FailureConflict {
			conflict++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("success=%d conflict=%d", success, conflict)
	}
}
func TestJournalPathAndRecordValidation(t *testing.T) {
	path, current, now := journalFixture(t)
	if _, err := Open("relative", uint32(os.Getuid())); ClassOf(err) != FailurePath {
		t.Fatal("relative accepted")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, uint32(os.Getuid())); ClassOf(err) != FailurePath {
		t.Fatal("permissions accepted")
	}
	_ = os.Chmod(path, 0o600)
	bad := current
	bad.Phase = PhaseRemotePrepared
	bad.PrepareSHA256 = jdigest("prepare")
	bad.NextCheckpointSHA256 = jdigest("future")
	bad.RecordSHA256 = recordDigest(bad)
	if _, err := CanonicalRecordV1(bad); ClassOf(err) != FailureRecord {
		t.Fatal("future field accepted")
	}
	if _, err := NewRecordV1("BAD", "idem", "unknown", "x", "x", "x", now); ClassOf(err) != FailureRecord {
		t.Fatal("bad initial accepted")
	}
	if ClassOf(nil) != FailureIO {
		t.Fatal("nil class")
	}
}
func TestJournalLockCancellationInvalidAdvanceAndCrashTemp(t *testing.T) {
	path, current, now := journalFixture(t)
	first := openJournal(t, path, now)
	defer first.Close()
	second := openJournal(t, path, now)
	defer second.Close()
	held, err := first.lock(context.Background(), syscall.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = second.Load(ctx); ClassOf(err) != FailureIO {
		t.Fatalf("cancelled lock=%v", err)
	}
	unlock(held)
	bad := current
	bad.RecordSHA256 = jdigest("wrong")
	if _, err = first.Advance(context.Background(), bad, current); ClassOf(err) != FailureRecord {
		t.Fatalf("invalid advance=%v", err)
	}
	if err = os.WriteFile(path+".next", []byte(`{"bad":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	prepared, _ := Next(current, PhaseRemotePrepared, jdigest("prepare"), "", now)
	if _, err = first.Advance(context.Background(), current, prepared); ClassOf(err) != FailurePath {
		t.Fatalf("malicious temp=%v", err)
	}
	_ = os.Remove(path + ".next")
	var nilStore *Store
	if err = nilStore.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestJournalAllPhaseShapesAndTransitionMutation(t *testing.T) {
	path, current, now := journalFixture(t)
	store := openJournal(t, path, now)
	defer store.Close()
	prepared, _ := Next(current, PhaseRemotePrepared, jdigest("prepare"), "", now)
	mutated := prepared
	mutated.OperationID = "operation.other"
	mutated.RecordSHA256 = recordDigest(mutated)
	if _, err := store.Advance(context.Background(), current, mutated); ClassOf(err) != FailureTransition {
		t.Fatalf("identity mutation=%v", err)
	}
	manual, _ := Next(current, PhaseManualReview, "", "ANCHOR_RECOVERY_UNAVAILABLE", now)
	if manual.FailureClass == "" || validateRecord(manual) != nil {
		t.Fatal("manual shape")
	}
	for _, phase := range []Phase{PhaseCreated, PhaseRemotePrepared, PhaseLocalCommitted, PhaseRemoteFinalized, PhaseLocalFinalized, PhaseManualReview} {
		if !validPhase(phase) {
			t.Fatalf("phase %s", phase)
		}
	}
	if validPhase("UNKNOWN") || validOperation("unknown") || phaseAtLeast(PhaseManualReview, PhaseCreated) {
		t.Fatal("enum validation")
	}
}
func TestCreateJournalExclusiveAndDurable(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	record, err := NewRecordV1("operation.create", "idem.create", "commit-bundle", jdigest("floor"), jdigest("checkpoint"), jdigest("handoff"), now)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "created.json")
	store, err := Create(path, uint32(os.Getuid()), record)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load(context.Background())
	if err != nil || !recordEqual(record, loaded) {
		t.Fatalf("created=%#v %v", loaded, err)
	}
	_ = store.Close()
	if _, err = Create(path, uint32(os.Getuid()), record); ClassOf(err) != FailureConflict {
		t.Fatalf("overwrite=%v", err)
	}
	bad := record
	bad.Sequence = 2
	bad.RecordSHA256 = recordDigest(bad)
	if _, err = Create(filepath.Join(directory, "bad.json"), uint32(os.Getuid()), bad); ClassOf(err) != FailureRecord {
		t.Fatalf("bad initial=%v", err)
	}
	if _, err = Create("relative", uint32(os.Getuid()), record); ClassOf(err) != FailurePath {
		t.Fatalf("relative create=%v", err)
	}
	if FailurePath.ExitCode() != 158 || FailureRecord.ExitCode() != 159 || FailureConflict.ExitCode() != 160 || FailureTransition.ExitCode() != 161 || FailureIO.ExitCode() != 162 {
		t.Fatal("unstable exits")
	}
}
