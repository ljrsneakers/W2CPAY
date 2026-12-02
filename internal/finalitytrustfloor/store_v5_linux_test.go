//go:build linux

package finalitytrustfloor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrecovery"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrevocation"
)

func TestAnchoredV5PrepareCommitFinalizeAndRestoreFence(t *testing.T) {
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	anchorTrustRaw, anchorPin, anchorKeys := v5AnchorTrust(t, now)
	state := StateV5{Schema: SchemaV5, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("bundle-7"), CurrentRotationSHA256: strings.Repeat("0", 64), CurrentRevocationSHA256: strings.Repeat("0", 64), RevokedTargets: []RevokedTargetV3{}, ConsumedHandoffs: []ConsumedHandoffV4{}, AnchorEpoch: 1, AnchorCheckpointSHA256: digest("placeholder"), PendingPrepareSHA256: zeroStateDigest}
	currentProjection, _ := AnchorFloorSHA256V5(state)
	currentCheckpoint := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Epoch: 1, FloorSHA256: currentProjection, PreviousCheckpointSHA256: zeroStateDigest, PrepareSHA256: zeroStateDigest, IssuedAt: handoffTime(now.Add(-time.Minute)), ExpiresAt: handoffTime(now.Add(30 * time.Minute))}
	signV5Checkpoint(&currentCheckpoint, anchorKeys)
	currentCheckpointRaw, _ := json.Marshal(currentCheckpoint)
	state.AnchorCheckpointSHA256 = finalityflooranchor.SHA256(currentCheckpointRaw)
	floorRaw, _ := CanonicalStateV5(state)
	op := validReceipt(8, state.RootSHA256, state.CurrentBundleSHA256, digest("bundle-8"))
	opRaw, _ := json.Marshal(op)
	handoffTrust, handoffPin, challengeRaw, attestationRaw, build := v4HandoffFixture(t, floorRaw, opRaw, "commit-bundle", now)
	handoffReceipt, err := finalityhandoff.Verify(handoffTrust, handoffPin, challengeRaw, attestationRaw, opRaw, "commit-bundle", build, now)
	if err != nil {
		t.Fatal(err)
	}
	handoffRaw, _ := finalityhandoff.CanonicalReceiptV1(handoffReceipt)
	predicted := cloneStateV5(state)
	predicted.MinimumBundleSequence = 8
	predicted.CurrentBundleSHA256 = digest("bundle-8")
	predicted.AnchorEpoch = 2
	predicted.ConsumedHandoffs = []ConsumedHandoffV4{{ChallengeSHA256: handoffReceipt.ChallengeSHA256, ExpiresAt: handoffReceipt.ValidUntil}}
	nextProjection, _ := AnchorFloorSHA256V5(predicted)
	prepare := finalityflooranchor.PrepareV1{Schema: finalityflooranchor.PrepareSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", CurrentCheckpointSHA256: finalityflooranchor.SHA256(currentCheckpointRaw), CurrentEpoch: 1, CurrentFloorSHA256: currentProjection, NextEpoch: 2, NextFloorSHA256: nextProjection, HandoffReceiptSHA256: finalityflooranchor.SHA256(handoffRaw), Operation: "commit-bundle", Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), IssuedAt: handoffTime(now.Add(-30 * time.Second)), ExpiresAt: handoffTime(now.Add(2 * time.Minute))}
	signV5Prepare(&prepare, anchorKeys)
	prepareRaw, _ := json.Marshal(prepare)
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor.json")
	if err = os.WriteFile(path, floorRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.clock = func() time.Time { return now }
	pending, gotHandoff, err := store.CommitAnchoredV5(context.Background(), state, anchorTrustRaw, anchorPin, currentCheckpointRaw, prepareRaw, handoffTrust, handoffPin, challengeRaw, attestationRaw, opRaw, "commit-bundle", build)
	if err != nil {
		t.Fatal(err)
	}
	if pending.AnchorEpoch != 2 || pending.PendingPrepareSHA256 != finalityflooranchor.SHA256(prepareRaw) || pending.AnchorCheckpointSHA256 != state.AnchorCheckpointSHA256 || gotHandoff.ReceiptSHA256 != handoffReceipt.ReceiptSHA256 {
		t.Fatalf("pending=%#v", pending)
	}
	if err = store.ValidateAnchorV5(context.Background(), anchorTrustRaw, anchorPin, currentCheckpointRaw); ClassOf(err) != FailureConflict {
		t.Fatalf("pending validation=%v", err)
	}
	if _, _, err = store.CommitAnchoredV5(context.Background(), pending, anchorTrustRaw, anchorPin, currentCheckpointRaw, prepareRaw, handoffTrust, handoffPin, challengeRaw, attestationRaw, opRaw, "commit-bundle", build); ClassOf(err) != FailureConflict {
		t.Fatalf("pending replay=%v", err)
	}
	nextCheckpoint := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Epoch: 2, FloorSHA256: nextProjection, PreviousCheckpointSHA256: finalityflooranchor.SHA256(currentCheckpointRaw), PrepareSHA256: finalityflooranchor.SHA256(prepareRaw), IssuedAt: handoffTime(now.Add(-10 * time.Second)), ExpiresAt: handoffTime(now.Add(30 * time.Minute))}
	signV5Checkpoint(&nextCheckpoint, anchorKeys)
	nextCheckpointRaw, _ := json.Marshal(nextCheckpoint)
	finalized, err := store.FinalizeAnchorV5(context.Background(), pending, anchorTrustRaw, anchorPin, currentCheckpointRaw, prepareRaw, nextCheckpointRaw)
	if err != nil {
		t.Fatal(err)
	}
	if finalized.PendingPrepareSHA256 != zeroStateDigest || finalized.AnchorCheckpointSHA256 != finalityflooranchor.SHA256(nextCheckpointRaw) {
		t.Fatalf("finalized=%#v", finalized)
	}
	loaded, err := store.LoadV5(context.Background())
	if err != nil || !stateV5Equal(loaded, finalized) {
		t.Fatalf("load=%#v err=%v", loaded, err)
	}
	if _, err = store.FinalizeAnchorV5(context.Background(), finalized, anchorTrustRaw, anchorPin, currentCheckpointRaw, prepareRaw, nextCheckpointRaw); ClassOf(err) != FailureConflict {
		t.Fatalf("double finalize=%v", err)
	}
	if err = store.ValidateAnchorV5(context.Background(), anchorTrustRaw, anchorPin, nextCheckpointRaw); err != nil {
		t.Fatalf("final anchor validation=%v", err)
	}
	if err = store.ValidateAnchorV5(context.Background(), anchorTrustRaw, digest("wrong-anchor-pin"), nextCheckpointRaw); finalityflooranchor.ClassOf(err) != finalityflooranchor.FailureTrust {
		t.Fatalf("bad anchor pin=%v", err)
	}
	// Restoring the old bytes cannot be reconciled with the epoch-2 checkpoint.
	if _, err = finalityflooranchor.VerifyCheckpoint(anchorTrustRaw, anchorPin, nextCheckpointRaw, state.AnchorEpoch, "", now); err != nil {
		t.Fatal(err)
	}
	if nextCheckpoint.Epoch <= state.AnchorEpoch || nextCheckpoint.FloorSHA256 == currentProjection {
		t.Fatal("restore rollback not detectable")
	}
	rollbackPath := filepath.Join(directory, "restored-old-floor.json")
	if err = os.WriteFile(rollbackPath, floorRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	rollbackStore, err := Open(rollbackPath, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackStore.Close()
	rollbackStore.clock = func() time.Time { return now }
	if err = rollbackStore.ValidateAnchorV5(context.Background(), anchorTrustRaw, anchorPin, nextCheckpointRaw); ClassOf(err) != FailureRollback {
		t.Fatalf("restored backup accepted=%v", err)
	}
}

func TestStateV5CanonicalProjectionAndCrashTemp(t *testing.T) {
	state := StateV5{Schema: SchemaV5, RootSHA256: digest("root"), EmergencyRootSHA256: digest("emergency"), MinimumBundleSequence: 1, CurrentBundleSHA256: digest("bundle"), CurrentRotationSHA256: zeroStateDigest, CurrentRevocationSHA256: zeroStateDigest, RevokedTargets: []RevokedTargetV3{}, ConsumedHandoffs: []ConsumedHandoffV4{}, AnchorEpoch: 1, AnchorCheckpointSHA256: digest("checkpoint"), PendingPrepareSHA256: zeroStateDigest}
	raw, err := CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCanonicalStateV5(raw)
	if err != nil || !stateV5Equal(state, parsed) {
		t.Fatalf("roundtrip=%v", err)
	}
	projection, err := AnchorFloorSHA256V5(state)
	if err != nil || len(projection) != 64 {
		t.Fatalf("projection=%s %v", projection, err)
	}
	changedMetadata := state
	changedMetadata.AnchorCheckpointSHA256 = digest("other-checkpoint")
	changedMetadata.PendingPrepareSHA256 = digest("prepare")
	projection2, err := AnchorFloorSHA256V5(changedMetadata)
	if err != nil || projection2 != projection {
		t.Fatal("anchor metadata entered projection")
	}
	bad := state
	bad.AnchorEpoch = 0
	if _, err = CanonicalStateV5(bad); ClassOf(err) != FailureState {
		t.Fatal("zero epoch accepted")
	}
	bad = state
	bad.AnchorCheckpointSHA256 = zeroStateDigest
	if _, err = CanonicalStateV5(bad); ClassOf(err) != FailureState {
		t.Fatal("zero checkpoint accepted")
	}
	bad = state
	bad.RevokedTargets = nil
	if _, err = CanonicalStateV5(bad); ClassOf(err) != FailureState {
		t.Fatal("nil revoked targets accepted")
	}
	bad = state
	bad.ConsumedHandoffs = nil
	if _, err = CanonicalStateV5(bad); ClassOf(err) != FailureState {
		t.Fatal("nil consumed handoffs accepted")
	}
	if _, err = ParseCanonicalStateV5(append(raw, '\n')); ClassOf(err) != FailureState {
		t.Fatal("noncanonical accepted")
	}
	directory := t.TempDir()
	_ = os.Chmod(directory, 0o700)
	path := filepath.Join(directory, "floor.json")
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path+".next", raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err = store.removeCrashTemp(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path + ".next"); !os.IsNotExist(err) {
		t.Fatalf("v5 temp remains=%v", err)
	}
}

func TestV5ReadLeaseBlocksExclusiveStoreWriterUntilRelease(t *testing.T) {
	fixture := newAnchoredV5RecoveryFixture(t, nil)
	store, path := openV5RecoveryStore(t, fixture.post, fixture.now)
	defer store.Close()
	postRaw, err := CanonicalStateV5(fixture.post)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := store.LeaseExactV5(context.Background(), postRaw)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if _, err = store.LeaseExactV5(context.Background(), append(append([]byte{}, postRaw...), '\n')); ClassOf(err) != FailureState {
		t.Fatalf("noncanonical lease input=%v", err)
	}
	other, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	type lockResult struct {
		file *os.File
		err  error
	}
	result := make(chan lockResult, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		file, lockErr := other.lock(ctx, syscall.LOCK_EX)
		result <- lockResult{file: file, err: lockErr}
	}()
	select {
	case got := <-result:
		if got.file != nil {
			unlockClose(got.file)
		}
		t.Fatalf("exclusive writer crossed live read lease: %v", got.err)
	case <-time.After(50 * time.Millisecond):
	}
	cancelled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if file, lockErr := other.lock(cancelled, syscall.LOCK_EX); lockErr == nil || file != nil {
		if file != nil {
			unlockClose(file)
		}
		t.Fatalf("cancelled exclusive lock unexpectedly acquired: %v", lockErr)
	}
	lease.Release()
	select {
	case got := <-result:
		if got.err != nil || got.file == nil {
			t.Fatalf("exclusive writer did not acquire after release: %v", got.err)
		}
		unlockClose(got.file)
	case <-time.After(time.Second):
		t.Fatal("exclusive writer remained blocked after release")
	}
	lease.Release()
}

func TestAnchoredV5CommitOrRecoverAfterExpiryDoesNotWriteAgain(t *testing.T) {
	fixture := newAnchoredV5RecoveryFixture(t, nil)
	store, path := openV5RecoveryStore(t, fixture.pre, fixture.now)
	defer store.Close()
	writes := 0
	store.faultHook = func(string) { writes++ }
	got, receipt, err := store.CommitAnchoredV5OrRecover(
		context.Background(), fixture.pre, fixture.handoffReceiptRaw,
		fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw,
		fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
		fixture.operationRaw, fixture.operation, fixture.build,
	)
	if err != nil || !stateV5Equal(got, fixture.post) || receipt.ReceiptSHA256 != fixture.handoffReceipt.ReceiptSHA256 {
		t.Fatalf("fresh got=%#v receipt=%#v err=%v", got, receipt, err)
	}
	if writes != 2 {
		t.Fatalf("fresh write hooks=%d", writes)
	}
	committedRaw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	store.clock = func() time.Time { return fixture.now.Add(40 * time.Minute) }
	writesBeforeRecovery := writes
	got, receipt, err = store.CommitAnchoredV5OrRecover(
		context.Background(), fixture.pre, fixture.handoffReceiptRaw,
		fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw,
		fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
		fixture.operationRaw, fixture.operation, fixture.build,
	)
	if err != nil || !stateV5Equal(got, fixture.post) || receipt.ReceiptSHA256 != fixture.handoffReceipt.ReceiptSHA256 {
		t.Fatalf("recovery got=%#v receipt=%#v err=%v", got, receipt, err)
	}
	afterRecoveryRaw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if writes != writesBeforeRecovery || !bytes.Equal(committedRaw, afterRecoveryRaw) {
		t.Fatalf("recovery rewrote Floor: hooks %d -> %d", writesBeforeRecovery, writes)
	}

	expiredStore, expiredPath := openV5RecoveryStore(t, fixture.pre, fixture.now.Add(40*time.Minute))
	defer expiredStore.Close()
	expiredWrites := 0
	expiredStore.faultHook = func(string) { expiredWrites++ }
	if _, _, err = expiredStore.CommitAnchoredV5OrRecover(
		context.Background(), fixture.pre, fixture.handoffReceiptRaw,
		fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw,
		fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
		fixture.operationRaw, fixture.operation, fixture.build,
	); err == nil {
		t.Fatal("expired evidence wrote a fresh pre-state")
	}
	expiredRaw, readErr := os.ReadFile(expiredPath)
	preRaw, _ := CanonicalStateV5(fixture.pre)
	if readErr != nil || expiredWrites != 0 || !bytes.Equal(expiredRaw, preRaw) {
		t.Fatalf("expired fresh attempt changed Floor: writes=%d read=%v", expiredWrites, readErr)
	}

	futureStore, futurePath := openV5RecoveryStore(t, fixture.pre, fixture.now.Add(-25*time.Second))
	defer futureStore.Close()
	futureWrites := 0
	futureStore.faultHook = func(string) { futureWrites++ }
	if _, _, err = futureStore.CommitAnchoredV5OrRecover(
		context.Background(), fixture.pre, fixture.handoffReceiptRaw,
		fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw,
		fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
		fixture.operationRaw, fixture.operation, fixture.build,
	); ClassOf(err) != FailureRollback {
		t.Fatalf("future prepare err=%v", err)
	}
	futureRaw, readErr := os.ReadFile(futurePath)
	if readErr != nil || futureWrites != 0 || !bytes.Equal(futureRaw, preRaw) {
		t.Fatalf("future prepare changed Floor: writes=%d read=%v", futureWrites, readErr)
	}
}

func TestAnchoredV5CommitOrRecoverRequiresPrepareHandoffValidityOverlap(t *testing.T) {
	fixture := newAnchoredV5RecoveryFixture(t, nil)
	handoffValidUntil, err := time.Parse("2006-01-02T15:04:05.000000Z", fixture.handoffReceipt.ValidUntil)
	if err != nil {
		t.Fatal(err)
	}
	reissuePrepare := func(t *testing.T, issuedAt time.Time) []byte {
		t.Helper()
		var prepare finalityflooranchor.PrepareV1
		if unmarshalErr := json.Unmarshal(fixture.prepareRaw, &prepare); unmarshalErr != nil {
			t.Fatal(unmarshalErr)
		}
		prepare.IssuedAt = handoffTime(issuedAt)
		prepare.ExpiresAt = handoffTime(issuedAt.Add(2 * time.Minute))
		signV5Prepare(&prepare, fixture.anchorKeys)
		raw, marshalErr := json.Marshal(prepare)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		return raw
	}
	call := func(store *Store, prepareRaw []byte) (StateV5, finalityhandoff.ReceiptV1, error) {
		return store.CommitAnchoredV5OrRecover(
			context.Background(), fixture.pre, fixture.handoffReceiptRaw,
			fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, prepareRaw,
			fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
			fixture.operationRaw, fixture.operation, fixture.build,
		)
	}

	t.Run("exact post rejects non-overlapping history", func(t *testing.T) {
		prepareRaw := reissuePrepare(t, handoffValidUntil.Add(time.Microsecond))
		post := cloneStateV5(fixture.post)
		post.PendingPrepareSHA256 = finalityflooranchor.SHA256(prepareRaw)
		store, path := openV5RecoveryStore(t, post, fixture.now.Add(40*time.Minute))
		defer store.Close()
		writes := 0
		store.faultHook = func(string) { writes++ }
		if _, _, callErr := call(store, prepareRaw); ClassOf(callErr) != FailureRollback {
			t.Fatalf("non-overlapping exact post err=%v", callErr)
		}
		gotRaw, readErr := os.ReadFile(path)
		postRaw, _ := CanonicalStateV5(post)
		if readErr != nil || writes != 0 || !bytes.Equal(gotRaw, postRaw) {
			t.Fatalf("non-overlapping recovery changed Floor: writes=%d read=%v", writes, readErr)
		}
	})

	t.Run("exact pre rejects non-overlapping history without write", func(t *testing.T) {
		issuedAt := handoffValidUntil.Add(time.Microsecond)
		prepareRaw := reissuePrepare(t, issuedAt)
		store, path := openV5RecoveryStore(t, fixture.pre, issuedAt)
		defer store.Close()
		writes := 0
		store.faultHook = func(string) { writes++ }
		if _, _, callErr := call(store, prepareRaw); ClassOf(callErr) != FailureRollback {
			t.Fatalf("non-overlapping exact pre err=%v", callErr)
		}
		gotRaw, readErr := os.ReadFile(path)
		preRaw, _ := CanonicalStateV5(fixture.pre)
		if readErr != nil || writes != 0 || !bytes.Equal(gotRaw, preRaw) {
			t.Fatalf("non-overlapping fresh attempt changed Floor: writes=%d read=%v", writes, readErr)
		}
	})

	t.Run("equal boundary is rejected", func(t *testing.T) {
		prepareRaw := reissuePrepare(t, handoffValidUntil)
		store, path := openV5RecoveryStore(t, fixture.pre, handoffValidUntil)
		defer store.Close()
		writes := 0
		store.faultHook = func(string) { writes++ }
		if _, _, callErr := call(store, prepareRaw); ClassOf(callErr) != FailureRollback {
			t.Fatalf("equal validity boundary err=%v", callErr)
		}
		gotRaw, readErr := os.ReadFile(path)
		preRaw, _ := CanonicalStateV5(fixture.pre)
		if readErr != nil || writes != 0 || !bytes.Equal(gotRaw, preRaw) {
			t.Fatalf("equal-boundary attempt changed Floor: writes=%d read=%v", writes, readErr)
		}
	})

	t.Run("one microsecond overlap permits fresh commit", func(t *testing.T) {
		issuedAt := handoffValidUntil.Add(-time.Microsecond)
		prepareRaw := reissuePrepare(t, issuedAt)
		store, _ := openV5RecoveryStore(t, fixture.pre, issuedAt)
		defer store.Close()
		got, receipt, callErr := call(store, prepareRaw)
		want := cloneStateV5(fixture.post)
		want.PendingPrepareSHA256 = finalityflooranchor.SHA256(prepareRaw)
		if callErr != nil || !stateV5Equal(got, want) || receipt.ReceiptSHA256 != fixture.handoffReceipt.ReceiptSHA256 {
			t.Fatalf("one-microsecond overlap got=%#v receipt=%#v err=%v", got, receipt, callErr)
		}
	})

	t.Run("expired exact post recovers when historical validity overlaps", func(t *testing.T) {
		store, path := openV5RecoveryStore(t, fixture.post, fixture.now.Add(40*time.Minute))
		defer store.Close()
		writes := 0
		store.faultHook = func(string) { writes++ }
		got, receipt, callErr := call(store, fixture.prepareRaw)
		if callErr != nil || !stateV5Equal(got, fixture.post) || receipt.ReceiptSHA256 != fixture.handoffReceipt.ReceiptSHA256 {
			t.Fatalf("expired exact-post recovery got=%#v receipt=%#v err=%v", got, receipt, callErr)
		}
		gotRaw, readErr := os.ReadFile(path)
		postRaw, _ := CanonicalStateV5(fixture.post)
		if readErr != nil || writes != 0 || !bytes.Equal(gotRaw, postRaw) {
			t.Fatalf("historical recovery changed Floor: writes=%d read=%v", writes, readErr)
		}
	})
}

func TestAnchoredV5CommitOrRecoverRequiresTimedOperationAtPrepareIssuance(t *testing.T) {
	for _, operation := range []string{"commit-rotation", "commit-revocation", "commit-recovery"} {
		t.Run(operation, func(t *testing.T) {
			t.Run("expiry equality rejects exact post", func(t *testing.T) {
				fixture := newTimedAnchoredV5RecoveryFixture(t, operation, 0)
				store, path := openV5RecoveryStore(t, fixture.post, fixture.now.Add(40*time.Minute))
				defer store.Close()
				writes := 0
				store.faultHook = func(string) { writes++ }
				_, _, err := store.CommitAnchoredV5OrRecover(
					context.Background(), fixture.pre, fixture.handoffReceiptRaw,
					fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw,
					fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
					fixture.operationRaw, fixture.operation, fixture.build,
				)
				if ClassOf(err) != FailureRollback {
					t.Fatalf("operation expiry equality err=%v", err)
				}
				postRaw, _ := CanonicalStateV5(fixture.post)
				gotRaw, readErr := os.ReadFile(path)
				if readErr != nil || writes != 0 || !bytes.Equal(gotRaw, postRaw) {
					t.Fatalf("rejected recovery changed Floor: writes=%d read=%v", writes, readErr)
				}
			})
			t.Run("one microsecond overlap recovers exact post", func(t *testing.T) {
				fixture := newTimedAnchoredV5RecoveryFixture(t, operation, time.Microsecond)
				store, path := openV5RecoveryStore(t, fixture.post, fixture.now.Add(40*time.Minute))
				defer store.Close()
				writes := 0
				store.faultHook = func(string) { writes++ }
				got, handoff, err := store.CommitAnchoredV5OrRecover(
					context.Background(), fixture.pre, fixture.handoffReceiptRaw,
					fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw,
					fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
					fixture.operationRaw, fixture.operation, fixture.build,
				)
				if err != nil || !stateV5Equal(got, fixture.post) || handoff.ReceiptSHA256 != fixture.handoffReceipt.ReceiptSHA256 {
					t.Fatalf("overlap got=%#v handoff=%#v err=%v", got, handoff, err)
				}
				postRaw, _ := CanonicalStateV5(fixture.post)
				gotRaw, readErr := os.ReadFile(path)
				if readErr != nil || writes != 0 || !bytes.Equal(gotRaw, postRaw) {
					t.Fatalf("exact-post recovery wrote Floor: writes=%d read=%v", writes, readErr)
				}
			})
		})
	}
}

func TestAnchoredV5CommitOrRecoverDeterministicCutoffAndArtifactBinding(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	cutoff := now.Add(-30 * time.Second)
	consumed := []ConsumedHandoffV4{
		{ChallengeSHA256: digest("cutoff-before"), ExpiresAt: handoffTime(cutoff.Add(-time.Microsecond))},
		{ChallengeSHA256: digest("cutoff-equal"), ExpiresAt: handoffTime(cutoff)},
		{ChallengeSHA256: digest("cutoff-after"), ExpiresAt: handoffTime(cutoff.Add(time.Microsecond))},
	}
	sort.Slice(consumed, func(i, j int) bool { return consumed[i].ChallengeSHA256 < consumed[j].ChallengeSHA256 })
	fixture := newAnchoredV5RecoveryFixtureAt(t, now, consumed)
	store, _ := openV5RecoveryStore(t, fixture.pre, fixture.now)
	defer store.Close()
	got, _, err := store.CommitAnchoredV5OrRecover(
		context.Background(), fixture.pre, fixture.handoffReceiptRaw,
		fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw,
		fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
		fixture.operationRaw, fixture.operation, fixture.build,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ConsumedHandoffs) != 2 || !consumedHandoff(got.ConsumedHandoffs, digest("cutoff-after")) || !consumedHandoff(got.ConsumedHandoffs, fixture.handoffReceipt.ChallengeSHA256) || consumedHandoff(got.ConsumedHandoffs, digest("cutoff-before")) || consumedHandoff(got.ConsumedHandoffs, digest("cutoff-equal")) {
		t.Fatalf("cutoff ledger=%#v", got.ConsumedHandoffs)
	}

	bindingFixture := newAnchoredV5RecoveryFixture(t, nil)
	bindingStore, bindingPath := openV5RecoveryStore(t, bindingFixture.pre, bindingFixture.now)
	defer bindingStore.Close()
	bindingWrites := 0
	bindingStore.faultHook = func(string) { bindingWrites++ }
	var wrongSelf finalityhandoff.ReceiptV1
	if err = json.Unmarshal(bindingFixture.handoffReceiptRaw, &wrongSelf); err != nil {
		t.Fatal(err)
	}
	wrongSelf.ReceiptSHA256 = digest("wrong-self-digest")
	wrongSelfRaw, _ := json.Marshal(wrongSelf)
	if _, _, err = bindingStore.CommitAnchoredV5OrRecover(
		context.Background(), bindingFixture.pre, wrongSelfRaw,
		bindingFixture.anchorTrustRaw, bindingFixture.anchorPin, bindingFixture.currentCheckpointRaw, bindingFixture.prepareRaw,
		bindingFixture.handoffTrustRaw, bindingFixture.handoffPin, bindingFixture.challengeRaw, bindingFixture.attestationRaw,
		bindingFixture.operationRaw, bindingFixture.operation, bindingFixture.build,
	); err == nil {
		t.Fatal("bad handoff self digest accepted")
	}
	wrongOperation := bindingFixture.handoffReceipt
	wrongOperation.ReceiptFileSHA256 = digest("wrong-operation-receipt")
	wrongOperation.ReceiptSHA256 = ""
	wrongOperationPreimage, _ := json.Marshal(wrongOperation)
	wrongOperation.ReceiptSHA256 = finalitytrustfloorSHA256(append(append([]byte(finalityhandoff.ReceiptDomainV1), 0), wrongOperationPreimage...))
	wrongOperationRaw, _ := json.Marshal(wrongOperation)
	if _, parseErr := finalityhandoff.ParseCanonicalReceiptV1(wrongOperationRaw); parseErr != nil {
		t.Fatalf("test expected receipt is not self-consistent: %v", parseErr)
	}
	if _, _, err = bindingStore.CommitAnchoredV5OrRecover(
		context.Background(), bindingFixture.pre, wrongOperationRaw,
		bindingFixture.anchorTrustRaw, bindingFixture.anchorPin, bindingFixture.currentCheckpointRaw, bindingFixture.prepareRaw,
		bindingFixture.handoffTrustRaw, bindingFixture.handoffPin, bindingFixture.challengeRaw, bindingFixture.attestationRaw,
		bindingFixture.operationRaw, bindingFixture.operation, bindingFixture.build,
	); ClassOf(err) != FailureConflict {
		t.Fatalf("wrong operation digest=%v", err)
	}
	bindingRaw, readErr := os.ReadFile(bindingPath)
	bindingPreRaw, _ := CanonicalStateV5(bindingFixture.pre)
	if readErr != nil || bindingWrites != 0 || !bytes.Equal(bindingRaw, bindingPreRaw) {
		t.Fatalf("artifact rejection wrote Floor: writes=%d read=%v", bindingWrites, readErr)
	}

	// Exact post-state reconciliation is not a state-only shortcut. It must
	// still prove the caller retained the byte-identical durable artifact.
	recoveredStore, recoveredPath := openV5RecoveryStore(t, bindingFixture.post, bindingFixture.now.Add(40*time.Minute))
	defer recoveredStore.Close()
	recoveredWrites := 0
	recoveredStore.faultHook = func(string) { recoveredWrites++ }
	if _, _, err = recoveredStore.CommitAnchoredV5OrRecover(
		context.Background(), bindingFixture.pre, wrongOperationRaw,
		bindingFixture.anchorTrustRaw, bindingFixture.anchorPin, bindingFixture.currentCheckpointRaw, bindingFixture.prepareRaw,
		bindingFixture.handoffTrustRaw, bindingFixture.handoffPin, bindingFixture.challengeRaw, bindingFixture.attestationRaw,
		bindingFixture.operationRaw, bindingFixture.operation, bindingFixture.build,
	); ClassOf(err) != FailureConflict {
		t.Fatalf("exact post accepted wrong durable artifact: %v", err)
	}
	recoveredRaw, readErr := os.ReadFile(recoveredPath)
	expectedPostRaw, _ := CanonicalStateV5(bindingFixture.post)
	if readErr != nil || recoveredWrites != 0 || !bytes.Equal(recoveredRaw, expectedPostRaw) {
		t.Fatalf("failed post recovery changed Floor: writes=%d read=%v", recoveredWrites, readErr)
	}
}

func TestAnchoredV5OrRecoverRejectsNearMissStates(t *testing.T) {
	fixture := newAnchoredV5RecoveryFixture(t, nil)
	commitNearMiss := cloneStateV5(fixture.post)
	commitNearMiss.PendingPrepareSHA256 = digest("near-miss-prepare")
	commitStore, _ := openV5RecoveryStore(t, commitNearMiss, fixture.now)
	defer commitStore.Close()
	commitWrites := 0
	commitStore.faultHook = func(string) { commitWrites++ }
	if _, _, err := commitStore.CommitAnchoredV5OrRecover(
		context.Background(), fixture.pre, fixture.handoffReceiptRaw,
		fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw,
		fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
		fixture.operationRaw, fixture.operation, fixture.build,
	); ClassOf(err) != FailureConflict || commitWrites != 0 {
		t.Fatalf("commit near miss err=%v writes=%d", err, commitWrites)
	}

	finalNearMiss := cloneStateV5(fixture.finalized)
	finalNearMiss.AnchorCheckpointSHA256 = digest("near-miss-checkpoint")
	finalStore, _ := openV5RecoveryStore(t, finalNearMiss, fixture.now)
	defer finalStore.Close()
	finalWrites := 0
	finalStore.faultHook = func(string) { finalWrites++ }
	if _, err := finalStore.FinalizeAnchorV5OrRecover(context.Background(), fixture.post, fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw, fixture.nextCheckpointRaw); ClassOf(err) != FailureConflict || finalWrites != 0 {
		t.Fatalf("finalize near miss err=%v writes=%d", err, finalWrites)
	}
}

func TestAnchorV5FinalizeOrRecoverAfterExpiryDoesNotWriteAgain(t *testing.T) {
	fixture := newAnchoredV5RecoveryFixture(t, nil)
	store, path := openV5RecoveryStore(t, fixture.post, fixture.now)
	defer store.Close()
	writes := 0
	store.faultHook = func(string) { writes++ }
	got, err := store.FinalizeAnchorV5OrRecover(context.Background(), fixture.post, fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw, fixture.nextCheckpointRaw)
	if err != nil || !stateV5Equal(got, fixture.finalized) || writes != 2 {
		t.Fatalf("fresh got=%#v err=%v writes=%d", got, err, writes)
	}
	finalizedRaw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	store.clock = func() time.Time { return fixture.now.Add(40 * time.Minute) }
	writesBeforeRecovery := writes
	got, err = store.FinalizeAnchorV5OrRecover(context.Background(), fixture.post, fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw, fixture.nextCheckpointRaw)
	if err != nil || !stateV5Equal(got, fixture.finalized) {
		t.Fatalf("recovery got=%#v err=%v", got, err)
	}
	afterRecoveryRaw, readErr := os.ReadFile(path)
	if readErr != nil || writes != writesBeforeRecovery || !bytes.Equal(finalizedRaw, afterRecoveryRaw) {
		t.Fatalf("final recovery rewrote Floor: hooks %d -> %d read=%v", writesBeforeRecovery, writes, readErr)
	}

	expiredStore, expiredPath := openV5RecoveryStore(t, fixture.post, fixture.now.Add(40*time.Minute))
	defer expiredStore.Close()
	expiredWrites := 0
	expiredStore.faultHook = func(string) { expiredWrites++ }
	if _, err = expiredStore.FinalizeAnchorV5OrRecover(context.Background(), fixture.post, fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw, fixture.nextCheckpointRaw); err == nil {
		t.Fatal("expired checkpoint wrote a pending pre-state")
	}
	expiredRaw, readErr := os.ReadFile(expiredPath)
	pendingRaw, _ := CanonicalStateV5(fixture.post)
	if readErr != nil || expiredWrites != 0 || !bytes.Equal(expiredRaw, pendingRaw) {
		t.Fatalf("expired finalize changed Floor: writes=%d read=%v", expiredWrites, readErr)
	}
}

func TestAnchoredV5CommitOrRecoverRejectsMalformedInputsAndOrdering(t *testing.T) {
	fixture := newAnchoredV5RecoveryFixture(t, nil)
	preRaw, err := CanonicalStateV5(fixture.pre)
	if err != nil {
		t.Fatal(err)
	}
	var malformedAttestation finalityhandoff.AttestationV1
	if err = json.Unmarshal(fixture.attestationRaw, &malformedAttestation); err != nil {
		t.Fatal(err)
	}
	malformedAttestation.SignedAt = "invalid-time"
	malformedAttestationRaw, _ := json.Marshal(malformedAttestation)
	var malformedPrepare finalityflooranchor.PrepareV1
	if err = json.Unmarshal(fixture.prepareRaw, &malformedPrepare); err != nil {
		t.Fatal(err)
	}
	malformedPrepare.IssuedAt = "invalid-time"
	malformedPrepareRaw, _ := json.Marshal(malformedPrepare)
	tests := []struct {
		name            string
		expected        StateV5
		receiptRaw      []byte
		attestationRaw  []byte
		prepareRaw      []byte
		wantStoreClass  FailureClass
		wantAnchorClass finalityflooranchor.FailureClass
	}{
		{name: "invalid expected state", expected: func() StateV5 { value := cloneStateV5(fixture.pre); value.AnchorEpoch = 0; return value }(), receiptRaw: fixture.handoffReceiptRaw, attestationRaw: fixture.attestationRaw, prepareRaw: fixture.prepareRaw, wantStoreClass: FailureState},
		{name: "nil expected receipt", expected: fixture.pre, receiptRaw: nil, attestationRaw: fixture.attestationRaw, prepareRaw: fixture.prepareRaw},
		{name: "noncanonical expected receipt", expected: fixture.pre, receiptRaw: append(append([]byte{}, fixture.handoffReceiptRaw...), '\n'), attestationRaw: fixture.attestationRaw, prepareRaw: fixture.prepareRaw},
		{name: "nil attestation", expected: fixture.pre, receiptRaw: fixture.handoffReceiptRaw, attestationRaw: nil, prepareRaw: fixture.prepareRaw},
		{name: "malformed attestation time", expected: fixture.pre, receiptRaw: fixture.handoffReceiptRaw, attestationRaw: malformedAttestationRaw, prepareRaw: fixture.prepareRaw},
		{name: "nil prepare", expected: fixture.pre, receiptRaw: fixture.handoffReceiptRaw, attestationRaw: fixture.attestationRaw, prepareRaw: nil, wantAnchorClass: finalityflooranchor.FailureCanonical},
		{name: "malformed prepare time", expected: fixture.pre, receiptRaw: fixture.handoffReceiptRaw, attestationRaw: fixture.attestationRaw, prepareRaw: malformedPrepareRaw, wantAnchorClass: finalityflooranchor.FailureCanonical},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, path := openV5RecoveryStore(t, fixture.pre, fixture.now)
			defer store.Close()
			writes := 0
			store.faultHook = func(string) { writes++ }
			_, _, callErr := store.CommitAnchoredV5OrRecover(
				context.Background(), test.expected, test.receiptRaw,
				fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, test.prepareRaw,
				fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, test.attestationRaw,
				fixture.operationRaw, fixture.operation, fixture.build,
			)
			if callErr == nil {
				t.Fatal("malformed input accepted")
			}
			if test.wantStoreClass != "" && ClassOf(callErr) != test.wantStoreClass {
				t.Fatalf("class=%s err=%v", ClassOf(callErr), callErr)
			}
			if test.wantAnchorClass != "" && finalityflooranchor.ClassOf(callErr) != test.wantAnchorClass {
				t.Fatalf("anchor class=%s err=%v", finalityflooranchor.ClassOf(callErr), callErr)
			}
			gotRaw, readErr := os.ReadFile(path)
			if readErr != nil || writes != 0 || !bytes.Equal(gotRaw, preRaw) {
				t.Fatalf("rejection changed Floor: writes=%d read=%v", writes, readErr)
			}
		})
	}

	var prepare finalityflooranchor.PrepareV1
	if err = json.Unmarshal(fixture.prepareRaw, &prepare); err != nil {
		t.Fatal(err)
	}
	// The handoff was signed at now-30s. A witness Prepare issued before that
	// cannot authorize the later handoff, even when both signatures are valid.
	prepare.IssuedAt = handoffTime(fixture.now.Add(-40 * time.Second))
	prepare.ExpiresAt = handoffTime(fixture.now.Add(time.Minute))
	signV5Prepare(&prepare, fixture.anchorKeys)
	outOfOrderPrepareRaw, _ := json.Marshal(prepare)
	store, path := openV5RecoveryStore(t, fixture.pre, fixture.now)
	defer store.Close()
	writes := 0
	store.faultHook = func(string) { writes++ }
	if _, _, err = store.CommitAnchoredV5OrRecover(
		context.Background(), fixture.pre, fixture.handoffReceiptRaw,
		fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, outOfOrderPrepareRaw,
		fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
		fixture.operationRaw, fixture.operation, fixture.build,
	); ClassOf(err) != FailureRollback {
		t.Fatalf("out-of-order signed evidence err=%v", err)
	}
	gotRaw, readErr := os.ReadFile(path)
	if readErr != nil || writes != 0 || !bytes.Equal(gotRaw, preRaw) {
		t.Fatalf("out-of-order evidence changed Floor: writes=%d read=%v", writes, readErr)
	}
}

func TestAnchoredV5CommitOrRecoverRejectsCorruptStateAndFreshExpiry(t *testing.T) {
	fixture := newAnchoredV5RecoveryFixture(t, nil)
	store, path := openV5RecoveryStore(t, fixture.pre, fixture.now)
	defer store.Close()
	preRaw, _ := CanonicalStateV5(fixture.pre)
	if err := os.WriteFile(path, append(append([]byte{}, preRaw...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	writes := 0
	store.faultHook = func(string) { writes++ }
	if _, _, err := store.CommitAnchoredV5OrRecover(
		context.Background(), fixture.pre, fixture.handoffReceiptRaw,
		fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw,
		fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
		fixture.operationRaw, fixture.operation, fixture.build,
	); err == nil || writes != 0 {
		t.Fatalf("corrupt actual state err=%v writes=%d", err, writes)
	}

	// At exactly the attestation/Prepare expiry, historical replay still proves
	// the deterministic post-state, but the fresh pre-state must not be written.
	expiredStore, expiredPath := openV5RecoveryStore(t, fixture.pre, fixture.now.Add(2*time.Minute))
	defer expiredStore.Close()
	expiredWrites := 0
	expiredStore.faultHook = func(string) { expiredWrites++ }
	if _, _, err := expiredStore.CommitAnchoredV5OrRecover(
		context.Background(), fixture.pre, fixture.handoffReceiptRaw,
		fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw,
		fixture.handoffTrustRaw, fixture.handoffPin, fixture.challengeRaw, fixture.attestationRaw,
		fixture.operationRaw, fixture.operation, fixture.build,
	); err == nil {
		t.Fatal("fresh commit accepted evidence at exclusive expiry")
	}
	gotRaw, readErr := os.ReadFile(expiredPath)
	if readErr != nil || expiredWrites != 0 || !bytes.Equal(gotRaw, preRaw) {
		t.Fatalf("fresh expiry changed Floor: writes=%d read=%v", expiredWrites, readErr)
	}
}

func TestAnchorV5FinalizeOrRecoverRejectsMalformedTimeAndState(t *testing.T) {
	fixture := newAnchoredV5RecoveryFixture(t, nil)
	pendingRaw, err := CanonicalStateV5(fixture.post)
	if err != nil {
		t.Fatal(err)
	}
	var malformedCheckpoint finalityflooranchor.CheckpointV1
	if err = json.Unmarshal(fixture.nextCheckpointRaw, &malformedCheckpoint); err != nil {
		t.Fatal(err)
	}
	malformedCheckpoint.IssuedAt = "invalid-time"
	malformedCheckpointRaw, _ := json.Marshal(malformedCheckpoint)
	tests := []struct {
		name           string
		expected       StateV5
		actual         StateV5
		nextRaw        []byte
		now            time.Time
		wantStoreClass FailureClass
	}{
		{name: "invalid expected", expected: func() StateV5 { value := cloneStateV5(fixture.post); value.AnchorEpoch = 0; return value }(), actual: fixture.post, nextRaw: fixture.nextCheckpointRaw, now: fixture.now, wantStoreClass: FailureState},
		{name: "nil checkpoint", expected: fixture.post, nextRaw: nil, now: fixture.now},
		{name: "noncanonical checkpoint", expected: fixture.post, nextRaw: append(append([]byte{}, fixture.nextCheckpointRaw...), '\n'), now: fixture.now},
		{name: "malformed checkpoint time", expected: fixture.post, nextRaw: malformedCheckpointRaw, now: fixture.now},
		{name: "future checkpoint", expected: fixture.post, nextRaw: fixture.nextCheckpointRaw, now: fixture.now.Add(-11 * time.Second), wantStoreClass: FailureRollback},
		{name: "no pending prepare", expected: fixture.pre, nextRaw: fixture.nextCheckpointRaw, now: fixture.now, wantStoreClass: FailureConflict},
		{name: "wrong pending prepare", expected: func() StateV5 {
			value := cloneStateV5(fixture.post)
			value.PendingPrepareSHA256 = digest("wrong-pending")
			return value
		}(), nextRaw: fixture.nextCheckpointRaw, now: fixture.now, wantStoreClass: FailureConflict},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual := test.actual
			if actual.Schema == "" {
				actual = test.expected
			}
			store, path := openV5RecoveryStore(t, actual, test.now)
			defer store.Close()
			beforeRaw, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			writes := 0
			store.faultHook = func(string) { writes++ }
			_, callErr := store.FinalizeAnchorV5OrRecover(context.Background(), test.expected, fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw, test.nextRaw)
			if callErr == nil {
				t.Fatal("invalid finalize input accepted")
			}
			if test.wantStoreClass != "" && ClassOf(callErr) != test.wantStoreClass {
				t.Fatalf("class=%s err=%v", ClassOf(callErr), callErr)
			}
			afterRaw, readErr := os.ReadFile(path)
			if readErr != nil || writes != 0 || !bytes.Equal(beforeRaw, afterRaw) {
				t.Fatalf("rejection changed Floor: writes=%d read=%v", writes, readErr)
			}
		})
	}

	store, path := openV5RecoveryStore(t, fixture.post, fixture.now)
	defer store.Close()
	if err = os.WriteFile(path, append(append([]byte{}, pendingRaw...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	writes := 0
	store.faultHook = func(string) { writes++ }
	if _, err = store.FinalizeAnchorV5OrRecover(context.Background(), fixture.post, fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw, fixture.nextCheckpointRaw); err == nil || writes != 0 {
		t.Fatalf("corrupt actual state err=%v writes=%d", err, writes)
	}
}

func TestAnchorV5FinalizeOrRecoverFreshBoundaryAndTrustFailure(t *testing.T) {
	fixture := newAnchoredV5RecoveryFixture(t, nil)
	pendingRaw, _ := CanonicalStateV5(fixture.post)
	tests := []struct {
		name      string
		now       time.Time
		anchorPin string
	}{
		{name: "exclusive checkpoint expiry", now: fixture.now.Add(30 * time.Minute), anchorPin: fixture.anchorPin},
		{name: "wrong trust pin", now: fixture.now, anchorPin: digest("wrong-anchor-pin")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, path := openV5RecoveryStore(t, fixture.post, test.now)
			defer store.Close()
			writes := 0
			store.faultHook = func(string) { writes++ }
			if _, err := store.FinalizeAnchorV5OrRecover(context.Background(), fixture.post, fixture.anchorTrustRaw, test.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw, fixture.nextCheckpointRaw); err == nil {
				t.Fatal("fresh finalize accepted invalid evidence")
			}
			gotRaw, readErr := os.ReadFile(path)
			if readErr != nil || writes != 0 || !bytes.Equal(gotRaw, pendingRaw) {
				t.Fatalf("fresh rejection changed Floor: writes=%d read=%v", writes, readErr)
			}
		})
	}
}

func TestAnchorV5FinalizeOrRecoverRejectsCheckpointAtPrepareExpiry(t *testing.T) {
	fixture := newAnchoredV5RecoveryFixture(t, nil)
	var prepare finalityflooranchor.PrepareV1
	if err := json.Unmarshal(fixture.prepareRaw, &prepare); err != nil {
		t.Fatal(err)
	}
	prepareExpires, err := time.Parse("2006-01-02T15:04:05.000000Z", prepare.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	var next finalityflooranchor.CheckpointV1
	if err = json.Unmarshal(fixture.nextCheckpointRaw, &next); err != nil {
		t.Fatal(err)
	}
	next.IssuedAt = prepare.ExpiresAt
	next.ExpiresAt = handoffTime(prepareExpires.Add(30 * time.Minute))
	signV5Checkpoint(&next, fixture.anchorKeys)
	nextRaw, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	store, path := openV5RecoveryStore(t, fixture.post, prepareExpires)
	defer store.Close()
	writes := 0
	store.faultHook = func(string) { writes++ }
	if _, err = store.FinalizeAnchorV5OrRecover(context.Background(), fixture.post, fixture.anchorTrustRaw, fixture.anchorPin, fixture.currentCheckpointRaw, fixture.prepareRaw, nextRaw); finalityflooranchor.ClassOf(err) != finalityflooranchor.FailureTime {
		t.Fatalf("checkpoint at prepare expiry err=%v", err)
	}
	pendingRaw, _ := CanonicalStateV5(fixture.post)
	gotRaw, readErr := os.ReadFile(path)
	if readErr != nil || writes != 0 || !bytes.Equal(gotRaw, pendingRaw) {
		t.Fatalf("expiry equality changed Floor: writes=%d read=%v", writes, readErr)
	}
}

func TestAnchorV5FinalizeOrRecoverExactPostStillRequiresEvidence(t *testing.T) {
	fixture := newAnchoredV5RecoveryFixture(t, nil)
	finalizedRaw, _ := CanonicalStateV5(fixture.finalized)
	store, path := openV5RecoveryStore(t, fixture.finalized, fixture.now.Add(40*time.Minute))
	defer store.Close()
	writes := 0
	store.faultHook = func(string) { writes++ }
	if _, err := store.FinalizeAnchorV5OrRecover(context.Background(), fixture.post, fixture.anchorTrustRaw, digest("wrong-anchor-pin"), fixture.currentCheckpointRaw, fixture.prepareRaw, fixture.nextCheckpointRaw); err == nil {
		t.Fatal("exact finalized state bypassed signed evidence replay")
	}
	gotRaw, readErr := os.ReadFile(path)
	if readErr != nil || writes != 0 || !bytes.Equal(gotRaw, finalizedRaw) {
		t.Fatalf("failed finalized recovery changed Floor: writes=%d read=%v", writes, readErr)
	}
}

type anchoredV5RecoveryFixture struct {
	now                                                                            time.Time
	pre, post, finalized                                                           StateV5
	anchorTrustRaw, currentCheckpointRaw, prepareRaw, nextCheckpointRaw            []byte
	handoffTrustRaw, challengeRaw, attestationRaw, operationRaw, handoffReceiptRaw []byte
	anchorPin, handoffPin, operation, build                                        string
	handoffReceipt                                                                 finalityhandoff.ReceiptV1
	anchorKeys                                                                     []ed25519.PrivateKey
}

func newAnchoredV5RecoveryFixture(t *testing.T, consumed []ConsumedHandoffV4) anchoredV5RecoveryFixture {
	t.Helper()
	return newAnchoredV5RecoveryFixtureAt(t, time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC), consumed)
}

func newAnchoredV5RecoveryFixtureAt(t *testing.T, now time.Time, consumed []ConsumedHandoffV4) anchoredV5RecoveryFixture {
	t.Helper()
	if consumed == nil {
		consumed = []ConsumedHandoffV4{}
	}
	anchorTrustRaw, anchorPin, anchorKeys := v5AnchorTrust(t, now)
	pre := StateV5{Schema: SchemaV5, RootSHA256: digest("recovery-root"), EmergencyRootSHA256: digest("recovery-emergency"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("recovery-bundle-7"), CurrentRotationSHA256: zeroStateDigest, CurrentRevocationSHA256: zeroStateDigest, RevokedTargets: []RevokedTargetV3{}, ConsumedHandoffs: append([]ConsumedHandoffV4{}, consumed...), AnchorEpoch: 1, AnchorCheckpointSHA256: digest("recovery-placeholder"), PendingPrepareSHA256: zeroStateDigest}
	currentProjection, err := AnchorFloorSHA256V5(pre)
	if err != nil {
		t.Fatal(err)
	}
	currentCheckpoint := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Epoch: 1, FloorSHA256: currentProjection, PreviousCheckpointSHA256: zeroStateDigest, PrepareSHA256: zeroStateDigest, IssuedAt: handoffTime(now.Add(-time.Minute)), ExpiresAt: handoffTime(now.Add(30 * time.Minute))}
	signV5Checkpoint(&currentCheckpoint, anchorKeys)
	currentCheckpointRaw, _ := json.Marshal(currentCheckpoint)
	pre.AnchorCheckpointSHA256 = finalityflooranchor.SHA256(currentCheckpointRaw)
	preRaw, err := CanonicalStateV5(pre)
	if err != nil {
		t.Fatal(err)
	}
	operation := "commit-bundle"
	operationReceipt := validReceipt(8, pre.RootSHA256, pre.CurrentBundleSHA256, digest("recovery-bundle-8"))
	operationRaw, _ := json.Marshal(operationReceipt)
	handoffTrustRaw, handoffPin, challengeRaw, attestationRaw, build := v4HandoffFixture(t, preRaw, operationRaw, operation, now)
	handoffReceipt, err := finalityhandoff.Verify(handoffTrustRaw, handoffPin, challengeRaw, attestationRaw, operationRaw, operation, build, now)
	if err != nil {
		t.Fatal(err)
	}
	handoffReceiptRaw, err := finalityhandoff.CanonicalReceiptV1(handoffReceipt)
	if err != nil {
		t.Fatal(err)
	}
	signedAt := now.Add(-30 * time.Second)
	nextV4, err := applyAuthenticatedOperation(stateV5ToV4(pre), operation, operationRaw, signedAt)
	if err != nil {
		t.Fatal(err)
	}
	nextV4.ConsumedHandoffs = retainLiveHandoffs(pre.ConsumedHandoffs, signedAt)
	nextV4.ConsumedHandoffs = append(nextV4.ConsumedHandoffs, ConsumedHandoffV4{ChallengeSHA256: handoffReceipt.ChallengeSHA256, ExpiresAt: handoffReceipt.ValidUntil})
	sort.Slice(nextV4.ConsumedHandoffs, func(i, j int) bool {
		return nextV4.ConsumedHandoffs[i].ChallengeSHA256 < nextV4.ConsumedHandoffs[j].ChallengeSHA256
	})
	post := stateV4IntoV5(pre, nextV4)
	post.AnchorEpoch = 2
	nextProjection, err := AnchorFloorSHA256V5(post)
	if err != nil {
		t.Fatal(err)
	}
	prepare := finalityflooranchor.PrepareV1{Schema: finalityflooranchor.PrepareSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", CurrentCheckpointSHA256: finalityflooranchor.SHA256(currentCheckpointRaw), CurrentEpoch: 1, CurrentFloorSHA256: currentProjection, NextEpoch: 2, NextFloorSHA256: nextProjection, HandoffReceiptSHA256: finalityflooranchor.SHA256(handoffReceiptRaw), Operation: operation, Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), IssuedAt: handoffTime(now.Add(-20 * time.Second)), ExpiresAt: handoffTime(now.Add(2 * time.Minute))}
	signV5Prepare(&prepare, anchorKeys)
	prepareRaw, _ := json.Marshal(prepare)
	post.PendingPrepareSHA256 = finalityflooranchor.SHA256(prepareRaw)
	if _, err = CanonicalStateV5(post); err != nil {
		t.Fatal(err)
	}
	postProjection, err := AnchorFloorSHA256V5(post)
	if err != nil || postProjection != nextProjection {
		t.Fatalf("post projection=%s expected=%s err=%v", postProjection, nextProjection, err)
	}
	nextCheckpoint := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Epoch: 2, FloorSHA256: nextProjection, PreviousCheckpointSHA256: finalityflooranchor.SHA256(currentCheckpointRaw), PrepareSHA256: finalityflooranchor.SHA256(prepareRaw), IssuedAt: handoffTime(now.Add(-10 * time.Second)), ExpiresAt: handoffTime(now.Add(30 * time.Minute))}
	signV5Checkpoint(&nextCheckpoint, anchorKeys)
	nextCheckpointRaw, _ := json.Marshal(nextCheckpoint)
	finalized := cloneStateV5(post)
	finalized.AnchorCheckpointSHA256 = finalityflooranchor.SHA256(nextCheckpointRaw)
	finalized.PendingPrepareSHA256 = zeroStateDigest
	if _, err = CanonicalStateV5(finalized); err != nil {
		t.Fatal(err)
	}
	return anchoredV5RecoveryFixture{now: now, pre: pre, post: post, finalized: finalized, anchorTrustRaw: anchorTrustRaw, currentCheckpointRaw: currentCheckpointRaw, prepareRaw: prepareRaw, nextCheckpointRaw: nextCheckpointRaw, handoffTrustRaw: handoffTrustRaw, challengeRaw: challengeRaw, attestationRaw: attestationRaw, operationRaw: operationRaw, handoffReceiptRaw: handoffReceiptRaw, anchorPin: anchorPin, handoffPin: handoffPin, operation: operation, build: build, handoffReceipt: handoffReceipt, anchorKeys: anchorKeys}
}

func newTimedAnchoredV5RecoveryFixture(t *testing.T, operation string, operationOverlap time.Duration) anchoredV5RecoveryFixture {
	t.Helper()
	now := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)
	signedAt := now.Add(-30 * time.Second)
	prepareIssuedAt := now.Add(-20 * time.Second)
	operationExpiresAt := prepareIssuedAt.Add(operationOverlap)
	anchorTrustRaw, anchorPin, anchorKeys := v5AnchorTrust(t, now)
	pre := StateV5{Schema: SchemaV5, RootSHA256: digest("timed-root"), EmergencyRootSHA256: digest("timed-emergency"), MinimumBundleSequence: 7, CurrentBundleSHA256: digest("timed-bundle-7"), CurrentRotationSHA256: zeroStateDigest, CurrentRevocationSHA256: zeroStateDigest, RevokedTargets: []RevokedTargetV3{}, ConsumedHandoffs: []ConsumedHandoffV4{}, AnchorEpoch: 1, AnchorCheckpointSHA256: digest("timed-placeholder"), PendingPrepareSHA256: zeroStateDigest}
	if operation == "commit-recovery" {
		pre.RevocationSequence = 1
		pre.CurrentRevocationSHA256 = digest("timed-revocation-1")
		pre.RevokedTargets = []RevokedTargetV3{{Kind: "ROOT", Value: pre.RootSHA256}}
	}
	currentProjection, err := AnchorFloorSHA256V5(pre)
	if err != nil {
		t.Fatal(err)
	}
	currentCheckpoint := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Epoch: 1, FloorSHA256: currentProjection, PreviousCheckpointSHA256: zeroStateDigest, PrepareSHA256: zeroStateDigest, IssuedAt: handoffTime(now.Add(-time.Minute)), ExpiresAt: handoffTime(now.Add(30 * time.Minute))}
	signV5Checkpoint(&currentCheckpoint, anchorKeys)
	currentCheckpointRaw, _ := json.Marshal(currentCheckpoint)
	pre.AnchorCheckpointSHA256 = finalityflooranchor.SHA256(currentCheckpointRaw)
	preRaw, err := CanonicalStateV5(pre)
	if err != nil {
		t.Fatal(err)
	}
	v3 := stateV4ToV3(stateV5ToV4(pre))
	var operationRaw []byte
	switch operation {
	case "commit-rotation":
		receipt := validRotationReceipt(StateV2{RootSHA256: pre.RootSHA256, MinimumBundleSequence: pre.MinimumBundleSequence, CurrentBundleSHA256: pre.CurrentBundleSHA256, RotationSequence: pre.RotationSequence, CurrentRotationSHA256: pre.CurrentRotationSHA256}, digest("timed-new-root"))
		receipt.EffectiveAt = handoffTime(signedAt.Add(-time.Minute))
		receipt.ExpiresAt = handoffTime(operationExpiresAt)
		receipt = rehashRotation(receipt)
		operationRaw, _ = json.Marshal(receipt)
	case "commit-revocation":
		receipt := validRevocationReceipt(v3, []finalitytrustrevocation.TargetV1{{Kind: "ROOT_KEY", Value: "key.timed-revoked"}})
		receipt.EffectiveAt = handoffTime(signedAt.Add(-time.Minute))
		receipt.ExpiresAt = handoffTime(operationExpiresAt)
		receipt = rehashRevocation(receipt)
		operationRaw, _ = json.Marshal(receipt)
	case "commit-recovery":
		receipt := validRecoveryReceipt(v3, digest("timed-recovered-root"), digest("timed-recovered-bundle"))
		receipt.EffectiveAt = handoffTime(signedAt.Add(-time.Minute))
		receipt.ExpiresAt = handoffTime(operationExpiresAt)
		receipt.ReceiptSHA256 = ""
		unsigned, marshalErr := json.Marshal(receipt)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		receipt.ReceiptSHA256 = finalityflooranchor.SHA256(append(append([]byte(finalitytrustrecovery.ReceiptDomainV1), 0), unsigned...))
		operationRaw, _ = json.Marshal(receipt)
	default:
		t.Fatalf("unsupported timed operation %q", operation)
	}
	handoffTrustRaw, handoffPin, challengeRaw, attestationRaw, build := v4HandoffFixture(t, preRaw, operationRaw, operation, now)
	handoffReceipt, err := finalityhandoff.Verify(handoffTrustRaw, handoffPin, challengeRaw, attestationRaw, operationRaw, operation, build, now)
	if err != nil {
		t.Fatal(err)
	}
	handoffReceiptRaw, err := finalityhandoff.CanonicalReceiptV1(handoffReceipt)
	if err != nil {
		t.Fatal(err)
	}
	nextV4, err := applyAuthenticatedOperation(stateV5ToV4(pre), operation, operationRaw, signedAt)
	if err != nil {
		t.Fatal(err)
	}
	nextV4.ConsumedHandoffs = []ConsumedHandoffV4{{ChallengeSHA256: handoffReceipt.ChallengeSHA256, ExpiresAt: handoffReceipt.ValidUntil}}
	post := stateV4IntoV5(pre, nextV4)
	post.AnchorEpoch = 2
	nextProjection, err := AnchorFloorSHA256V5(post)
	if err != nil {
		t.Fatal(err)
	}
	prepare := finalityflooranchor.PrepareV1{Schema: finalityflooranchor.PrepareSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", CurrentCheckpointSHA256: finalityflooranchor.SHA256(currentCheckpointRaw), CurrentEpoch: 1, CurrentFloorSHA256: currentProjection, NextEpoch: 2, NextFloorSHA256: nextProjection, HandoffReceiptSHA256: finalityflooranchor.SHA256(handoffReceiptRaw), Operation: operation, Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), IssuedAt: handoffTime(prepareIssuedAt), ExpiresAt: handoffTime(prepareIssuedAt.Add(2 * time.Minute))}
	signV5Prepare(&prepare, anchorKeys)
	prepareRaw, _ := json.Marshal(prepare)
	post.PendingPrepareSHA256 = finalityflooranchor.SHA256(prepareRaw)
	nextCheckpoint := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Epoch: 2, FloorSHA256: nextProjection, PreviousCheckpointSHA256: finalityflooranchor.SHA256(currentCheckpointRaw), PrepareSHA256: finalityflooranchor.SHA256(prepareRaw), IssuedAt: handoffTime(now.Add(-10 * time.Second)), ExpiresAt: handoffTime(now.Add(30 * time.Minute))}
	signV5Checkpoint(&nextCheckpoint, anchorKeys)
	nextCheckpointRaw, _ := json.Marshal(nextCheckpoint)
	finalized := cloneStateV5(post)
	finalized.AnchorCheckpointSHA256 = finalityflooranchor.SHA256(nextCheckpointRaw)
	finalized.PendingPrepareSHA256 = zeroStateDigest
	return anchoredV5RecoveryFixture{now: now, pre: pre, post: post, finalized: finalized, anchorTrustRaw: anchorTrustRaw, currentCheckpointRaw: currentCheckpointRaw, prepareRaw: prepareRaw, nextCheckpointRaw: nextCheckpointRaw, handoffTrustRaw: handoffTrustRaw, challengeRaw: challengeRaw, attestationRaw: attestationRaw, operationRaw: operationRaw, handoffReceiptRaw: handoffReceiptRaw, anchorPin: anchorPin, handoffPin: handoffPin, operation: operation, build: build, handoffReceipt: handoffReceipt, anchorKeys: anchorKeys}
}

func openV5RecoveryStore(t *testing.T, state StateV5, now time.Time) (*Store, string) {
	t.Helper()
	raw, err := CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err = os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "floor.json")
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	store.clock = func() time.Time { return now }
	return store, path
}

func v5AnchorTrust(t *testing.T, now time.Time) ([]byte, string, []ed25519.PrivateKey) {
	t.Helper()
	keys := make([]ed25519.PrivateKey, 2)
	entries := make([]finalityflooranchor.WitnessKeyV1, 2)
	for i, name := range []string{"a", "b"} {
		seed := sha256.Sum256([]byte("v5-anchor-" + name))
		keys[i] = ed25519.NewKeyFromSeed(seed[:])
		entries[i] = finalityflooranchor.WitnessKeyV1{KeyID: "key." + name, OperatorID: "operator." + name, TrustRootID: "trust." + name, Algorithm: finalityflooranchor.AlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(keys[i].Public().(ed25519.PublicKey)), NotBefore: handoffTime(now.Add(-time.Hour)), ExpiresAt: handoffTime(now.Add(time.Hour))}
	}
	trust := finalityflooranchor.TrustV1{Schema: finalityflooranchor.TrustSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.primary", Sequence: 1, Threshold: 2, IssuedAt: handoffTime(now.Add(-2 * time.Hour)), NotBefore: handoffTime(now.Add(-time.Hour)), ExpiresAt: handoffTime(now.Add(time.Hour)), Keys: entries}
	raw, _ := json.Marshal(trust)
	return raw, finalityflooranchor.SHA256(raw), keys
}
func signV5Checkpoint(value *finalityflooranchor.CheckpointV1, keys []ed25519.PrivateKey) {
	copyValue := *value
	copyValue.Signatures = []finalityflooranchor.SignatureV1{}
	raw, _ := json.Marshal(copyValue)
	message := append(append([]byte(finalityflooranchor.CheckpointDomainV1), 0), raw...)
	value.Signatures = v5Signatures(keys, message)
}
func signV5Prepare(value *finalityflooranchor.PrepareV1, keys []ed25519.PrivateKey) {
	copyValue := *value
	copyValue.Signatures = []finalityflooranchor.SignatureV1{}
	raw, _ := json.Marshal(copyValue)
	message := append(append([]byte(finalityflooranchor.PrepareDomainV1), 0), raw...)
	value.Signatures = v5Signatures(keys, message)
}
func v5Signatures(keys []ed25519.PrivateKey, message []byte) []finalityflooranchor.SignatureV1 {
	result := make([]finalityflooranchor.SignatureV1, len(keys))
	for i, key := range keys {
		result[i] = finalityflooranchor.SignatureV1{KeyID: "key." + string(rune('a'+i)), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, message))}
	}
	return result
}
