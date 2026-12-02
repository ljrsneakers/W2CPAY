//go:build linux

package finalitytrustfloor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrecovery"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrevocation"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrotation"
)

type Store struct {
	dir                      *os.File
	root                     *os.Root
	name, lockName, nextName string
	uid                      uint32
	clock                    func() time.Time
	faultHook                func(string)
}

// V5ReadLease holds the Store's shared advisory lock after an exact canonical
// StateV5 comparison. Every Store writer uses the corresponding exclusive lock,
// so no writer can cross the verified-state-to-journal boundary until Release.
// The kernel releases the underlying flock if the process exits unexpectedly.
type V5ReadLease struct {
	lock *os.File
	once sync.Once
}

func (l *V5ReadLease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		if l.lock != nil {
			unlockClose(l.lock)
			l.lock = nil
		}
	})
}

func Open(path string, expectedUID uint32) (*Store, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fail(FailurePath)
	}
	directory, name := filepath.Split(path)
	if name == "" || name == "." || name == ".." {
		return nil, fail(FailurePath)
	}
	directory = filepath.Clean(directory)
	dir, err := os.Open(directory)
	if err != nil {
		return nil, fail(FailurePath)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		dir.Close()
		return nil, fail(FailurePath)
	}
	store := &Store{dir: dir, root: root, name: name, lockName: name + ".lock", nextName: name + ".next", uid: expectedUID, clock: time.Now}
	if err = store.validateDirectory(); err != nil {
		store.Close()
		return nil, err
	}
	if err = store.validateExisting(name); err != nil {
		store.Close()
		return nil, err
	}
	return store, nil
}
func (s *Store) Close() error {
	if s == nil || s.dir == nil {
		return nil
	}
	rootErr := s.root.Close()
	dirErr := s.dir.Close()
	if rootErr != nil {
		return rootErr
	}
	return dirErr
}
func (s *Store) Load(ctx context.Context) (StateV1, error) {
	lock, err := s.lock(ctx, syscall.LOCK_SH)
	if err != nil {
		return StateV1{}, err
	}
	defer unlockClose(lock)
	return s.readState()
}
func (s *Store) Advance(ctx context.Context, expected StateV1, receipt finalitytrust.ReceiptV1) (StateV1, error) {
	if validateState(expected) != nil {
		return StateV1{}, fail(FailureState)
	}
	if _, err := finalitytrust.CanonicalReceiptV1(receipt); err != nil {
		return StateV1{}, fail(FailureState)
	}
	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV1{}, err
	}
	defer unlockClose(lock)
	current, err := s.readState()
	if err != nil {
		return StateV1{}, err
	}
	if current != expected {
		return StateV1{}, fail(FailureConflict)
	}
	if receipt.RootSHA256 != current.RootSHA256 || receipt.Sequence <= current.MinimumSequence {
		return StateV1{}, fail(FailureRollback)
	}
	if receipt.PreviousBundleSHA256 != current.CurrentBundleSHA256 {
		return StateV1{}, fail(FailureConflict)
	}
	next := StateV1{Schema: SchemaV1, RootSHA256: current.RootSHA256, MinimumSequence: receipt.Sequence, CurrentBundleSHA256: receipt.BundleSHA256}
	raw, _ := CanonicalStateV1(next)
	if err = s.writeAtomic(raw); err != nil {
		return StateV1{}, err
	}
	return next, nil
}

func (s *Store) LoadV2(ctx context.Context) (StateV2, error) {
	lock, err := s.lock(ctx, syscall.LOCK_SH)
	if err != nil {
		return StateV2{}, err
	}
	defer unlockClose(lock)
	raw, err := s.readRaw()
	if err != nil {
		return StateV2{}, err
	}
	return ParseCanonicalStateV2(raw)
}
func (s *Store) AdvanceBundleV2(ctx context.Context, expected StateV2, receipt finalitytrust.ReceiptV1) (StateV2, error) {
	if validateStateV2(expected) != nil {
		return StateV2{}, fail(FailureState)
	}
	if _, err := finalitytrust.CanonicalReceiptV1(receipt); err != nil {
		return StateV2{}, fail(FailureState)
	}
	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV2{}, err
	}
	defer unlockClose(lock)
	raw, err := s.readRaw()
	if err != nil {
		return StateV2{}, err
	}
	current, err := ParseCanonicalStateV2(raw)
	if err != nil {
		return StateV2{}, err
	}
	if current != expected {
		return StateV2{}, fail(FailureConflict)
	}
	if receipt.RootSHA256 != current.RootSHA256 || receipt.Sequence <= current.MinimumBundleSequence {
		return StateV2{}, fail(FailureRollback)
	}
	if receipt.PreviousBundleSHA256 != current.CurrentBundleSHA256 {
		return StateV2{}, fail(FailureConflict)
	}
	next := current
	next.MinimumBundleSequence = receipt.Sequence
	next.CurrentBundleSHA256 = receipt.BundleSHA256
	nextRaw, _ := CanonicalStateV2(next)
	if err = s.writeAtomic(nextRaw); err != nil {
		return StateV2{}, err
	}
	return next, nil
}
func (s *Store) RotateRootV2(ctx context.Context, expected StateV2, receipt finalitytrustrotation.ReceiptV1, now time.Time) (StateV2, error) {
	if validateStateV2(expected) != nil {
		return StateV2{}, fail(FailureState)
	}
	if _, err := finalitytrustrotation.CanonicalReceiptV1(receipt); err != nil {
		return StateV2{}, fail(FailureState)
	}
	effective, effectiveErr := time.Parse("2006-01-02T15:04:05.000000Z", receipt.EffectiveAt)
	expires, expiresErr := time.Parse("2006-01-02T15:04:05.000000Z", receipt.ExpiresAt)
	now = now.UTC().Truncate(time.Microsecond)
	if effectiveErr != nil || expiresErr != nil || now.Before(effective) || !now.Before(expires) {
		return StateV2{}, fail(FailureRollback)
	}
	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV2{}, err
	}
	defer unlockClose(lock)
	if !withinWindow(s.clock(), receipt.EffectiveAt, receipt.ExpiresAt) {
		return StateV2{}, fail(FailureRollback)
	}
	raw, err := s.readRaw()
	if err != nil {
		return StateV2{}, err
	}
	current, err := ParseCanonicalStateV2(raw)
	if err != nil {
		return StateV2{}, err
	}
	if current != expected {
		return StateV2{}, fail(FailureConflict)
	}
	if receipt.OldRootSHA256 != current.RootSHA256 || receipt.MinimumBundleSequence != current.MinimumBundleSequence || receipt.CurrentBundleSHA256 != current.CurrentBundleSHA256 {
		return StateV2{}, fail(FailureConflict)
	}
	if receipt.RotationSequence != current.RotationSequence+1 || receipt.PreviousRotationSHA256 != current.CurrentRotationSHA256 || receipt.RotationSHA256 == current.CurrentRotationSHA256 || receipt.NewRootSHA256 == current.RootSHA256 {
		return StateV2{}, fail(FailureRollback)
	}
	next := current
	next.RootSHA256 = receipt.NewRootSHA256
	next.RotationSequence = receipt.RotationSequence
	next.CurrentRotationSHA256 = receipt.RotationSHA256
	nextRaw, _ := CanonicalStateV2(next)
	if err = s.writeAtomic(nextRaw); err != nil {
		return StateV2{}, err
	}
	return next, nil
}
func (s *Store) LoadV3(ctx context.Context) (StateV3, error) {
	lock, err := s.lock(ctx, syscall.LOCK_SH)
	if err != nil {
		return StateV3{}, err
	}
	defer unlockClose(lock)
	raw, err := s.readRaw()
	if err != nil {
		return StateV3{}, err
	}
	return ParseCanonicalStateV3(raw)
}

// LoadV4 loads the authenticated-handoff floor candidate under a shared lock.
func (s *Store) LoadV4(ctx context.Context) (StateV4, error) {
	lock, err := s.lock(ctx, syscall.LOCK_SH)
	if err != nil {
		return StateV4{}, err
	}
	defer unlockClose(lock)
	raw, err := s.readRaw()
	if err != nil {
		return StateV4{}, err
	}
	return ParseCanonicalStateV4(raw)
}

func (s *Store) LoadV5(ctx context.Context) (StateV5, error) {
	lock, err := s.lock(ctx, syscall.LOCK_SH)
	if err != nil {
		return StateV5{}, err
	}
	defer unlockClose(lock)
	raw, err := s.readRaw()
	if err != nil {
		return StateV5{}, err
	}
	return ParseCanonicalStateV5(raw)
}

// LeaseExactV5 acquires and retains a shared Store lock only when the protected
// Floor is byte-identical to expectedCanonical. Callers must Release the lease
// after their dependent durable journal CAS has completed.
func (s *Store) LeaseExactV5(ctx context.Context, expectedCanonical []byte) (*V5ReadLease, error) {
	if s == nil || ctx == nil {
		return nil, fail(FailureState)
	}
	expectedCanonical = bytes.Clone(expectedCanonical)
	if _, err := ParseCanonicalStateV5(expectedCanonical); err != nil {
		return nil, err
	}
	lock, err := s.lock(ctx, syscall.LOCK_SH)
	if err != nil {
		return nil, err
	}
	actual, err := s.readRaw()
	if err != nil {
		unlockClose(lock)
		return nil, err
	}
	if !bytes.Equal(actual, expectedCanonical) {
		unlockClose(lock)
		return nil, fail(FailureConflict)
	}
	return &V5ReadLease{lock: lock}, nil
}

// CommitAnchoredV5 consumes a witness prepare and a verifier handoff in the
// same local Floor replacement. Finalizing the external checkpoint is separate
// and recoverable through FinalizeAnchorV5.
func (s *Store) CommitAnchoredV5(ctx context.Context, expected StateV5, anchorTrustRaw []byte, anchorTrustPin string, currentCheckpointRaw, prepareRaw []byte, handoffTrustRaw []byte, handoffTrustPin string, challengeRaw, attestationRaw, operationReceiptRaw []byte, operation, verifierBuild string) (StateV5, finalityhandoff.ReceiptV1, error) {
	if validateStateV5(expected) != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureState)
	}
	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	defer unlockClose(lock)
	raw, err := s.readRaw()
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	current, err := ParseCanonicalStateV5(raw)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	if !stateV5Equal(current, expected) {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureConflict)
	}
	if current.PendingPrepareSHA256 != zeroStateDigest {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureConflict)
	}
	now := s.clock().UTC().Truncate(time.Microsecond)
	checkpoint, err := finalityflooranchor.VerifyCheckpoint(anchorTrustRaw, anchorTrustPin, currentCheckpointRaw, current.AnchorEpoch, "", now)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	currentProjection, err := AnchorFloorSHA256V5(current)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	if checkpoint.Epoch != current.AnchorEpoch || checkpoint.FloorSHA256 != currentProjection || finalityflooranchor.SHA256(currentCheckpointRaw) != current.AnchorCheckpointSHA256 {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureRollback)
	}
	handoff, err := finalityhandoff.Verify(handoffTrustRaw, handoffTrustPin, challengeRaw, attestationRaw, operationReceiptRaw, operation, verifierBuild, now)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	if handoff.ExpectedFloorSHA256 != finalitytrustfloorSHA256(raw) || consumedHandoff(current.ConsumedHandoffs, handoff.ChallengeSHA256) {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureConflict)
	}
	nextV4, err := applyAuthenticatedOperation(stateV5ToV4(current), operation, operationReceiptRaw, now)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	nextV4.ConsumedHandoffs = retainLiveHandoffs(current.ConsumedHandoffs, now)
	nextV4.ConsumedHandoffs = append(nextV4.ConsumedHandoffs, ConsumedHandoffV4{ChallengeSHA256: handoff.ChallengeSHA256, ExpiresAt: handoff.ValidUntil})
	sort.Slice(nextV4.ConsumedHandoffs, func(i, j int) bool {
		return nextV4.ConsumedHandoffs[i].ChallengeSHA256 < nextV4.ConsumedHandoffs[j].ChallengeSHA256
	})
	next := stateV4IntoV5(current, nextV4)
	next.AnchorEpoch = current.AnchorEpoch + 1
	next.PendingPrepareSHA256 = finalityflooranchor.SHA256(prepareRaw)
	nextProjection, err := AnchorFloorSHA256V5(next)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	handoffRaw, err := finalityhandoff.CanonicalReceiptV1(handoff)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureState)
	}
	prepare, err := finalityflooranchor.VerifyPrepare(anchorTrustRaw, anchorTrustPin, currentCheckpointRaw, prepareRaw, currentProjection, nextProjection, finalityflooranchor.SHA256(handoffRaw), operation, now)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	if prepare.NextEpoch != next.AnchorEpoch {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureRollback)
	}
	nextRaw, err := CanonicalStateV5(next)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	if err = s.writeAtomic(nextRaw); err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	return next, handoff, nil
}

// CommitAnchoredV5OrRecover performs the same fresh commit as
// CommitAnchoredV5, but it can also reconcile the exact deterministic state
// produced by a previous successful call whose response was lost. Recovery is
// evidence replay only: it never rewrites an already committed Floor.
//
// expectedHandoffReceiptRaw is a durable artifact supplied by the caller. The
// Store independently derives the receipt from the signed handoff inputs and
// requires byte-for-byte equality before any state write is possible.
func (s *Store) CommitAnchoredV5OrRecover(ctx context.Context, expected StateV5, expectedHandoffReceiptRaw []byte, anchorTrustRaw []byte, anchorTrustPin string, currentCheckpointRaw, prepareRaw []byte, handoffTrustRaw []byte, handoffTrustPin string, challengeRaw, attestationRaw, operationReceiptRaw []byte, operation, verifierBuild string) (StateV5, finalityhandoff.ReceiptV1, error) {
	expectedRaw, err := CanonicalStateV5(expected)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureState)
	}
	expected, err = ParseCanonicalStateV5(expectedRaw)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureState)
	}
	expectedHandoffReceiptRaw = bytes.Clone(expectedHandoffReceiptRaw)
	anchorTrustRaw = bytes.Clone(anchorTrustRaw)
	currentCheckpointRaw = bytes.Clone(currentCheckpointRaw)
	prepareRaw = bytes.Clone(prepareRaw)
	handoffTrustRaw = bytes.Clone(handoffTrustRaw)
	challengeRaw = bytes.Clone(challengeRaw)
	attestationRaw = bytes.Clone(attestationRaw)
	operationReceiptRaw = bytes.Clone(operationReceiptRaw)
	if _, err = finalityhandoff.ParseCanonicalReceiptV1(expectedHandoffReceiptRaw); err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	attestation, err := finalityhandoff.ParseCanonicalAttestationV1(attestationRaw)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	prepareDocument, err := finalityflooranchor.ParseCanonicalPrepareV1(prepareRaw)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	signedAt, signedErr := time.Parse("2006-01-02T15:04:05.000000Z", attestation.SignedAt)
	prepareIssuedAt, prepareTimeErr := time.Parse("2006-01-02T15:04:05.000000Z", prepareDocument.IssuedAt)
	if signedErr != nil || prepareTimeErr != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureState)
	}

	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	defer unlockClose(lock)
	actualRaw, err := s.readRaw()
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	if _, err = ParseCanonicalStateV5(actualRaw); err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	observedNow := s.clock().UTC().Truncate(time.Microsecond)
	if signedAt.After(prepareIssuedAt) || prepareIssuedAt.After(observedNow) {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureRollback)
	}

	post, postRaw, handoff, currentProjection, nextProjection, err := replayAnchoredV5Commit(
		expected, expectedRaw, expectedHandoffReceiptRaw,
		anchorTrustRaw, anchorTrustPin, currentCheckpointRaw, prepareRaw,
		handoffTrustRaw, handoffTrustPin, challengeRaw, attestationRaw,
		operationReceiptRaw, operation, verifierBuild, signedAt, prepareIssuedAt,
	)
	if err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	if bytes.Equal(actualRaw, postRaw) {
		return post, handoff, nil
	}
	if !bytes.Equal(actualRaw, expectedRaw) {
		return StateV5{}, finalityhandoff.ReceiptV1{}, fail(FailureConflict)
	}
	if err = verifyFreshAnchoredV5Commit(
		expected, expectedRaw, expectedHandoffReceiptRaw,
		anchorTrustRaw, anchorTrustPin, currentCheckpointRaw, prepareRaw,
		handoffTrustRaw, handoffTrustPin, challengeRaw, attestationRaw,
		operationReceiptRaw, operation, verifierBuild, currentProjection,
		nextProjection, post.AnchorEpoch, observedNow,
	); err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	if err = s.writeAtomic(postRaw); err != nil {
		return StateV5{}, finalityhandoff.ReceiptV1{}, err
	}
	return post, handoff, nil
}

func (s *Store) FinalizeAnchorV5(ctx context.Context, expected StateV5, anchorTrustRaw []byte, anchorTrustPin string, previousCheckpointRaw, prepareRaw, nextCheckpointRaw []byte) (StateV5, error) {
	if validateStateV5(expected) != nil {
		return StateV5{}, fail(FailureState)
	}
	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV5{}, err
	}
	defer unlockClose(lock)
	raw, err := s.readRaw()
	if err != nil {
		return StateV5{}, err
	}
	current, err := ParseCanonicalStateV5(raw)
	if err != nil {
		return StateV5{}, err
	}
	if !stateV5Equal(current, expected) {
		return StateV5{}, fail(FailureConflict)
	}
	if current.PendingPrepareSHA256 == zeroStateDigest || current.PendingPrepareSHA256 != finalityflooranchor.SHA256(prepareRaw) {
		return StateV5{}, fail(FailureConflict)
	}
	now := s.clock().UTC().Truncate(time.Microsecond)
	nextCheckpoint, err := finalityflooranchor.VerifyFinalizedCheckpoint(anchorTrustRaw, anchorTrustPin, previousCheckpointRaw, prepareRaw, nextCheckpointRaw, now)
	if err != nil {
		return StateV5{}, err
	}
	projection, err := AnchorFloorSHA256V5(current)
	if err != nil {
		return StateV5{}, err
	}
	if nextCheckpoint.Epoch != current.AnchorEpoch || nextCheckpoint.FloorSHA256 != projection || finalityflooranchor.SHA256(previousCheckpointRaw) != current.AnchorCheckpointSHA256 {
		return StateV5{}, fail(FailureRollback)
	}
	next := cloneStateV5(current)
	next.AnchorCheckpointSHA256 = finalityflooranchor.SHA256(nextCheckpointRaw)
	next.PendingPrepareSHA256 = zeroStateDigest
	nextRaw, err := CanonicalStateV5(next)
	if err != nil {
		return StateV5{}, err
	}
	if err = s.writeAtomic(nextRaw); err != nil {
		return StateV5{}, err
	}
	return next, nil
}

// FinalizeAnchorV5OrRecover finalizes an exact pending Floor, or reconciles the
// exact finalized Floor produced by an earlier successful call. Historical
// replay uses the signed next-checkpoint issuance time; only the fresh pre-state
// branch is additionally verified at the Store clock and allowed to write.
func (s *Store) FinalizeAnchorV5OrRecover(ctx context.Context, expected StateV5, anchorTrustRaw []byte, anchorTrustPin string, previousCheckpointRaw, prepareRaw, nextCheckpointRaw []byte) (StateV5, error) {
	expectedRaw, err := CanonicalStateV5(expected)
	if err != nil {
		return StateV5{}, fail(FailureState)
	}
	expected, err = ParseCanonicalStateV5(expectedRaw)
	if err != nil {
		return StateV5{}, fail(FailureState)
	}
	anchorTrustRaw = bytes.Clone(anchorTrustRaw)
	previousCheckpointRaw = bytes.Clone(previousCheckpointRaw)
	prepareRaw = bytes.Clone(prepareRaw)
	nextCheckpointRaw = bytes.Clone(nextCheckpointRaw)
	nextCheckpointDocument, err := finalityflooranchor.ParseCanonicalCheckpointV1(nextCheckpointRaw)
	if err != nil {
		return StateV5{}, err
	}
	nextCheckpointIssuedAt, err := time.Parse("2006-01-02T15:04:05.000000Z", nextCheckpointDocument.IssuedAt)
	if err != nil {
		return StateV5{}, fail(FailureState)
	}

	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV5{}, err
	}
	defer unlockClose(lock)
	actualRaw, err := s.readRaw()
	if err != nil {
		return StateV5{}, err
	}
	if _, err = ParseCanonicalStateV5(actualRaw); err != nil {
		return StateV5{}, err
	}
	observedNow := s.clock().UTC().Truncate(time.Microsecond)
	if nextCheckpointIssuedAt.After(observedNow) {
		return StateV5{}, fail(FailureRollback)
	}
	post, postRaw, err := replayAnchorV5Finalize(expected, anchorTrustRaw, anchorTrustPin, previousCheckpointRaw, prepareRaw, nextCheckpointRaw, nextCheckpointIssuedAt)
	if err != nil {
		return StateV5{}, err
	}
	if bytes.Equal(actualRaw, postRaw) {
		return post, nil
	}
	if !bytes.Equal(actualRaw, expectedRaw) {
		return StateV5{}, fail(FailureConflict)
	}
	freshPost, freshRaw, err := replayAnchorV5Finalize(expected, anchorTrustRaw, anchorTrustPin, previousCheckpointRaw, prepareRaw, nextCheckpointRaw, observedNow)
	if err != nil {
		return StateV5{}, err
	}
	if !stateV5Equal(freshPost, post) || !bytes.Equal(freshRaw, postRaw) {
		return StateV5{}, fail(FailureConflict)
	}
	if err = s.writeAtomic(postRaw); err != nil {
		return StateV5{}, err
	}
	return post, nil
}

func replayAnchoredV5Commit(expected StateV5, expectedRaw, expectedHandoffReceiptRaw, anchorTrustRaw []byte, anchorTrustPin string, currentCheckpointRaw, prepareRaw, handoffTrustRaw []byte, handoffTrustPin string, challengeRaw, attestationRaw, operationReceiptRaw []byte, operation, verifierBuild string, signedAt, prepareIssuedAt time.Time) (StateV5, []byte, finalityhandoff.ReceiptV1, string, string, error) {
	if expected.PendingPrepareSHA256 != zeroStateDigest {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", fail(FailureConflict)
	}
	currentProjection, err := AnchorFloorSHA256V5(expected)
	if err != nil {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", err
	}
	checkpoint, err := finalityflooranchor.VerifyCheckpoint(anchorTrustRaw, anchorTrustPin, currentCheckpointRaw, expected.AnchorEpoch, "", prepareIssuedAt)
	if err != nil {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", err
	}
	if checkpoint.Epoch != expected.AnchorEpoch || checkpoint.FloorSHA256 != currentProjection || finalityflooranchor.SHA256(currentCheckpointRaw) != expected.AnchorCheckpointSHA256 {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", fail(FailureRollback)
	}
	handoff, err := finalityhandoff.Verify(handoffTrustRaw, handoffTrustPin, challengeRaw, attestationRaw, operationReceiptRaw, operation, verifierBuild, signedAt)
	if err != nil {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", err
	}
	derivedHandoffRaw, err := finalityhandoff.CanonicalReceiptV1(handoff)
	if err != nil {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", fail(FailureState)
	}
	if !bytes.Equal(derivedHandoffRaw, expectedHandoffReceiptRaw) {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", fail(FailureConflict)
	}
	// The witness Prepare must have been issued while the verified handoff was
	// still valid. Equality is not an overlap because validity is end-exclusive.
	handoffValidUntil, err := time.Parse("2006-01-02T15:04:05.000000Z", handoff.ValidUntil)
	if err != nil || !prepareIssuedAt.Before(handoffValidUntil) {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", fail(FailureRollback)
	}
	if handoff.ExpectedFloorSHA256 != finalitytrustfloorSHA256(expectedRaw) || consumedHandoff(expected.ConsumedHandoffs, handoff.ChallengeSHA256) {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", fail(FailureConflict)
	}
	nextV4, err := applyAuthenticatedOperation(stateV5ToV4(expected), operation, operationReceiptRaw, signedAt)
	if err != nil {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", err
	}
	// Rotation, revocation, and emergency-recovery receipts have their own
	// end-exclusive validity windows. Replaying them at SignedAt determines the
	// immutable state/ledger cutoff, but an exact-post recovery must also prove
	// that the operation was still authorized when the witness issued Prepare.
	// Otherwise the recovered post-state could never have been produced by a
	// fresh Store call, which necessarily runs after Prepare issuance.
	switch operation {
	case "commit-rotation", "commit-revocation", "commit-recovery":
		if _, err = applyAuthenticatedOperation(stateV5ToV4(expected), operation, operationReceiptRaw, prepareIssuedAt); err != nil {
			return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", err
		}
	}
	// Check replay before pruning. An already-consumed challenge must not become
	// reusable merely because its ledger entry expires at the deterministic
	// cutoff. Entries are retained only when ExpiresAt is strictly after it.
	nextV4.ConsumedHandoffs = retainLiveHandoffs(expected.ConsumedHandoffs, signedAt)
	nextV4.ConsumedHandoffs = append(nextV4.ConsumedHandoffs, ConsumedHandoffV4{ChallengeSHA256: handoff.ChallengeSHA256, ExpiresAt: handoff.ValidUntil})
	sort.Slice(nextV4.ConsumedHandoffs, func(i, j int) bool {
		return nextV4.ConsumedHandoffs[i].ChallengeSHA256 < nextV4.ConsumedHandoffs[j].ChallengeSHA256
	})
	next := stateV4IntoV5(expected, nextV4)
	next.AnchorEpoch = expected.AnchorEpoch + 1
	next.PendingPrepareSHA256 = finalityflooranchor.SHA256(prepareRaw)
	nextProjection, err := AnchorFloorSHA256V5(next)
	if err != nil {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", err
	}
	prepare, err := finalityflooranchor.VerifyPrepare(anchorTrustRaw, anchorTrustPin, currentCheckpointRaw, prepareRaw, currentProjection, nextProjection, finalityflooranchor.SHA256(expectedHandoffReceiptRaw), operation, prepareIssuedAt)
	if err != nil {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", err
	}
	if prepare.NextEpoch != next.AnchorEpoch {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", fail(FailureRollback)
	}
	nextRaw, err := CanonicalStateV5(next)
	if err != nil {
		return StateV5{}, nil, finalityhandoff.ReceiptV1{}, "", "", err
	}
	return next, nextRaw, handoff, currentProjection, nextProjection, nil
}

func verifyFreshAnchoredV5Commit(expected StateV5, expectedRaw, expectedHandoffReceiptRaw, anchorTrustRaw []byte, anchorTrustPin string, currentCheckpointRaw, prepareRaw, handoffTrustRaw []byte, handoffTrustPin string, challengeRaw, attestationRaw, operationReceiptRaw []byte, operation, verifierBuild, currentProjection, nextProjection string, nextEpoch uint64, now time.Time) error {
	checkpoint, err := finalityflooranchor.VerifyCheckpoint(anchorTrustRaw, anchorTrustPin, currentCheckpointRaw, expected.AnchorEpoch, "", now)
	if err != nil {
		return err
	}
	if checkpoint.Epoch != expected.AnchorEpoch || checkpoint.FloorSHA256 != currentProjection || finalityflooranchor.SHA256(currentCheckpointRaw) != expected.AnchorCheckpointSHA256 {
		return fail(FailureRollback)
	}
	handoff, err := finalityhandoff.Verify(handoffTrustRaw, handoffTrustPin, challengeRaw, attestationRaw, operationReceiptRaw, operation, verifierBuild, now)
	if err != nil {
		return err
	}
	handoffRaw, err := finalityhandoff.CanonicalReceiptV1(handoff)
	if err != nil {
		return fail(FailureState)
	}
	if !bytes.Equal(handoffRaw, expectedHandoffReceiptRaw) {
		return fail(FailureConflict)
	}
	if handoff.ExpectedFloorSHA256 != finalitytrustfloorSHA256(expectedRaw) || consumedHandoff(expected.ConsumedHandoffs, handoff.ChallengeSHA256) {
		return fail(FailureConflict)
	}
	if _, err = applyAuthenticatedOperation(stateV5ToV4(expected), operation, operationReceiptRaw, now); err != nil {
		return err
	}
	prepare, err := finalityflooranchor.VerifyPrepare(anchorTrustRaw, anchorTrustPin, currentCheckpointRaw, prepareRaw, currentProjection, nextProjection, finalityflooranchor.SHA256(expectedHandoffReceiptRaw), operation, now)
	if err != nil {
		return err
	}
	if prepare.NextEpoch != nextEpoch {
		return fail(FailureRollback)
	}
	return nil
}

func replayAnchorV5Finalize(expected StateV5, anchorTrustRaw []byte, anchorTrustPin string, previousCheckpointRaw, prepareRaw, nextCheckpointRaw []byte, at time.Time) (StateV5, []byte, error) {
	if expected.PendingPrepareSHA256 == zeroStateDigest || expected.PendingPrepareSHA256 != finalityflooranchor.SHA256(prepareRaw) {
		return StateV5{}, nil, fail(FailureConflict)
	}
	nextCheckpoint, err := finalityflooranchor.VerifyFinalizedCheckpoint(anchorTrustRaw, anchorTrustPin, previousCheckpointRaw, prepareRaw, nextCheckpointRaw, at)
	if err != nil {
		return StateV5{}, nil, err
	}
	projection, err := AnchorFloorSHA256V5(expected)
	if err != nil {
		return StateV5{}, nil, err
	}
	if nextCheckpoint.Epoch != expected.AnchorEpoch || nextCheckpoint.FloorSHA256 != projection || finalityflooranchor.SHA256(previousCheckpointRaw) != expected.AnchorCheckpointSHA256 {
		return StateV5{}, nil, fail(FailureRollback)
	}
	next := cloneStateV5(expected)
	next.AnchorCheckpointSHA256 = finalityflooranchor.SHA256(nextCheckpointRaw)
	next.PendingPrepareSHA256 = zeroStateDigest
	nextRaw, err := CanonicalStateV5(next)
	if err != nil {
		return StateV5{}, nil, err
	}
	return next, nextRaw, nil
}

// ValidateAnchorV5 rejects a finalized local Floor that is either ahead of,
// behind, or divergent from the independently supplied latest checkpoint.
func (s *Store) ValidateAnchorV5(ctx context.Context, anchorTrustRaw []byte, anchorTrustPin string, latestCheckpointRaw []byte) error {
	lock, err := s.lock(ctx, syscall.LOCK_SH)
	if err != nil {
		return err
	}
	defer unlockClose(lock)
	raw, err := s.readRaw()
	if err != nil {
		return err
	}
	current, err := ParseCanonicalStateV5(raw)
	if err != nil {
		return err
	}
	if current.PendingPrepareSHA256 != zeroStateDigest {
		return fail(FailureConflict)
	}
	now := s.clock().UTC().Truncate(time.Microsecond)
	checkpoint, err := finalityflooranchor.VerifyCheckpoint(anchorTrustRaw, anchorTrustPin, latestCheckpointRaw, current.AnchorEpoch, "", now)
	if err != nil {
		return err
	}
	projection, err := AnchorFloorSHA256V5(current)
	if err != nil {
		return err
	}
	if checkpoint.Epoch != current.AnchorEpoch || checkpoint.FloorSHA256 != projection || finalityflooranchor.SHA256(latestCheckpointRaw) != current.AnchorCheckpointSHA256 {
		return fail(FailureRollback)
	}
	return nil
}

// CommitAuthenticatedV4 verifies the verifier handoff and consumes its
// challenge in the same atomic floor-file replacement as the state transition.
func (s *Store) CommitAuthenticatedV4(ctx context.Context, expected StateV4, trustRaw []byte, trustPin string, challengeRaw, attestationRaw, operationReceiptRaw []byte, operation, verifierBuild string) (StateV4, finalityhandoff.ReceiptV1, error) {
	if validateStateV4(expected) != nil {
		return StateV4{}, finalityhandoff.ReceiptV1{}, fail(FailureState)
	}
	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV4{}, finalityhandoff.ReceiptV1{}, err
	}
	defer unlockClose(lock)
	raw, err := s.readRaw()
	if err != nil {
		return StateV4{}, finalityhandoff.ReceiptV1{}, err
	}
	current, err := ParseCanonicalStateV4(raw)
	if err != nil {
		return StateV4{}, finalityhandoff.ReceiptV1{}, err
	}
	if !stateV4Equal(current, expected) {
		return StateV4{}, finalityhandoff.ReceiptV1{}, fail(FailureConflict)
	}
	now := s.clock().UTC().Truncate(time.Microsecond)
	handoff, err := finalityhandoff.Verify(trustRaw, trustPin, challengeRaw, attestationRaw, operationReceiptRaw, operation, verifierBuild, now)
	if err != nil {
		return StateV4{}, finalityhandoff.ReceiptV1{}, err
	}
	if handoff.ExpectedFloorSHA256 != finalitytrustfloorSHA256(raw) || consumedHandoff(current.ConsumedHandoffs, handoff.ChallengeSHA256) {
		return StateV4{}, finalityhandoff.ReceiptV1{}, fail(FailureConflict)
	}
	next, err := applyAuthenticatedOperation(current, operation, operationReceiptRaw, now)
	if err != nil {
		return StateV4{}, finalityhandoff.ReceiptV1{}, err
	}
	next.ConsumedHandoffs = retainLiveHandoffs(current.ConsumedHandoffs, now)
	next.ConsumedHandoffs = append(next.ConsumedHandoffs, ConsumedHandoffV4{ChallengeSHA256: handoff.ChallengeSHA256, ExpiresAt: handoff.ValidUntil})
	sort.Slice(next.ConsumedHandoffs, func(i, j int) bool {
		return next.ConsumedHandoffs[i].ChallengeSHA256 < next.ConsumedHandoffs[j].ChallengeSHA256
	})
	if len(next.ConsumedHandoffs) > 1024 {
		return StateV4{}, finalityhandoff.ReceiptV1{}, fail(FailureState)
	}
	nextRaw, err := CanonicalStateV4(next)
	if err != nil {
		return StateV4{}, finalityhandoff.ReceiptV1{}, err
	}
	if err = s.writeAtomic(nextRaw); err != nil {
		return StateV4{}, finalityhandoff.ReceiptV1{}, err
	}
	return next, handoff, nil
}
func (s *Store) AdvanceBundleV3(ctx context.Context, expected StateV3, receipt finalitytrust.ReceiptV1) (StateV3, error) {
	if validateStateV3(expected) != nil {
		return StateV3{}, fail(FailureState)
	}
	if _, err := finalitytrust.CanonicalReceiptV1(receipt); err != nil {
		return StateV3{}, fail(FailureState)
	}
	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV3{}, err
	}
	defer unlockClose(lock)
	current, err := s.readStateV3()
	if err != nil {
		return StateV3{}, err
	}
	if !stateV3Equal(current, expected) {
		return StateV3{}, fail(FailureConflict)
	}
	if receipt.RootSHA256 != current.RootSHA256 || receipt.Sequence <= current.MinimumBundleSequence {
		return StateV3{}, fail(FailureRollback)
	}
	if receipt.PreviousBundleSHA256 != current.CurrentBundleSHA256 {
		return StateV3{}, fail(FailureConflict)
	}
	if bundleReceiptRevoked(current, receipt) {
		return StateV3{}, fail(FailureRollback)
	}
	next := cloneStateV3(current)
	next.MinimumBundleSequence = receipt.Sequence
	next.CurrentBundleSHA256 = receipt.BundleSHA256
	raw, _ := CanonicalStateV3(next)
	if err = s.writeAtomic(raw); err != nil {
		return StateV3{}, err
	}
	return next, nil
}
func (s *Store) RotateRootV3(ctx context.Context, expected StateV3, receipt finalitytrustrotation.ReceiptV1, now time.Time) (StateV3, error) {
	if validateStateV3(expected) != nil {
		return StateV3{}, fail(FailureState)
	}
	if _, err := finalitytrustrotation.CanonicalReceiptV1(receipt); err != nil {
		return StateV3{}, fail(FailureState)
	}
	if !withinWindow(now, receipt.EffectiveAt, receipt.ExpiresAt) {
		return StateV3{}, fail(FailureRollback)
	}
	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV3{}, err
	}
	defer unlockClose(lock)
	if !withinWindow(s.clock(), receipt.EffectiveAt, receipt.ExpiresAt) {
		return StateV3{}, fail(FailureRollback)
	}
	current, err := s.readStateV3()
	if err != nil {
		return StateV3{}, err
	}
	if !stateV3Equal(current, expected) {
		return StateV3{}, fail(FailureConflict)
	}
	if receipt.OldRootSHA256 != current.RootSHA256 || receipt.MinimumBundleSequence != current.MinimumBundleSequence || receipt.CurrentBundleSHA256 != current.CurrentBundleSHA256 {
		return StateV3{}, fail(FailureConflict)
	}
	if receipt.RotationSequence != current.RotationSequence+1 || receipt.PreviousRotationSHA256 != current.CurrentRotationSHA256 || receipt.RotationSHA256 == current.CurrentRotationSHA256 || receipt.NewRootSHA256 == current.RootSHA256 {
		return StateV3{}, fail(FailureRollback)
	}
	if rotationReceiptRevoked(current, receipt) {
		return StateV3{}, fail(FailureRollback)
	}
	next := cloneStateV3(current)
	next.RootSHA256 = receipt.NewRootSHA256
	next.RotationSequence = receipt.RotationSequence
	next.CurrentRotationSHA256 = receipt.RotationSHA256
	raw, _ := CanonicalStateV3(next)
	if err = s.writeAtomic(raw); err != nil {
		return StateV3{}, err
	}
	return next, nil
}
func (s *Store) ApplyRevocationV3(ctx context.Context, expected StateV3, receipt finalitytrustrevocation.ReceiptV1, now time.Time) (StateV3, error) {
	if validateStateV3(expected) != nil {
		return StateV3{}, fail(FailureState)
	}
	if _, err := finalitytrustrevocation.CanonicalReceiptV1(receipt); err != nil {
		return StateV3{}, fail(FailureState)
	}
	if !withinWindow(now, receipt.EffectiveAt, receipt.ExpiresAt) {
		return StateV3{}, fail(FailureRollback)
	}
	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV3{}, err
	}
	defer unlockClose(lock)
	if !withinWindow(s.clock(), receipt.EffectiveAt, receipt.ExpiresAt) {
		return StateV3{}, fail(FailureRollback)
	}
	current, err := s.readStateV3()
	if err != nil {
		return StateV3{}, err
	}
	if !stateV3Equal(current, expected) {
		return StateV3{}, fail(FailureConflict)
	}
	if receipt.ActiveRootSHA256 != current.RootSHA256 || receipt.EmergencyRootSHA256 != current.EmergencyRootSHA256 || receipt.MinimumBundleSequence != current.MinimumBundleSequence || receipt.CurrentBundleSHA256 != current.CurrentBundleSHA256 {
		return StateV3{}, fail(FailureConflict)
	}
	if receipt.RevocationSequence != current.RevocationSequence+1 || receipt.PreviousRevocationSHA256 != current.CurrentRevocationSHA256 || receipt.RevocationSHA256 == current.CurrentRevocationSHA256 {
		return StateV3{}, fail(FailureRollback)
	}
	next := cloneStateV3(current)
	for _, target := range receipt.Targets {
		candidate := RevokedTargetV3{Kind: target.Kind, Value: target.Value}
		if !containsTarget(next.RevokedTargets, candidate) {
			next.RevokedTargets = append(next.RevokedTargets, candidate)
		}
	}
	sort.Slice(next.RevokedTargets, func(i, j int) bool { return targetKey(next.RevokedTargets[i]) < targetKey(next.RevokedTargets[j]) })
	if len(next.RevokedTargets) > 1024 {
		return StateV3{}, fail(FailureState)
	}
	next.RevocationSequence = receipt.RevocationSequence
	next.CurrentRevocationSHA256 = receipt.RevocationSHA256
	raw, _ := CanonicalStateV3(next)
	if err = s.writeAtomic(raw); err != nil {
		return StateV3{}, err
	}
	return next, nil
}
func (s *Store) RecoverRootV3(ctx context.Context, expected StateV3, receipt finalitytrustrecovery.ReceiptV1, now time.Time) (StateV3, error) {
	if validateStateV3(expected) != nil {
		return StateV3{}, fail(FailureState)
	}
	if _, err := finalitytrustrecovery.CanonicalReceiptV1(receipt); err != nil {
		return StateV3{}, fail(FailureState)
	}
	if !withinWindow(now, receipt.EffectiveAt, receipt.ExpiresAt) {
		return StateV3{}, fail(FailureRollback)
	}
	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return StateV3{}, err
	}
	defer unlockClose(lock)
	if !withinWindow(s.clock(), receipt.EffectiveAt, receipt.ExpiresAt) {
		return StateV3{}, fail(FailureRollback)
	}
	current, err := s.readStateV3()
	if err != nil {
		return StateV3{}, err
	}
	if !stateV3Equal(current, expected) {
		return StateV3{}, fail(FailureConflict)
	}
	if receipt.CompromisedRootSHA256 != current.RootSHA256 || receipt.EmergencyRootSHA256 != current.EmergencyRootSHA256 || receipt.PreviousBundleSequence != current.MinimumBundleSequence || receipt.PreviousBundleSHA256 != current.CurrentBundleSHA256 || receipt.RevocationSequence != current.RevocationSequence || receipt.CurrentRevocationSHA256 != current.CurrentRevocationSHA256 {
		return StateV3{}, fail(FailureConflict)
	}
	if receipt.RotationSequence != current.RotationSequence+1 || receipt.PreviousRotationSHA256 != current.CurrentRotationSHA256 || receipt.NewBundleSequence <= current.MinimumBundleSequence || receipt.NewRootSHA256 == current.RootSHA256 || receipt.RecoverySHA256 == current.CurrentRotationSHA256 {
		return StateV3{}, fail(FailureRollback)
	}
	if !containsTarget(current.RevokedTargets, RevokedTargetV3{"ROOT", current.RootSHA256}) || recoveryReceiptRevoked(current, receipt) {
		return StateV3{}, fail(FailureRollback)
	}
	next := cloneStateV3(current)
	next.RootSHA256 = receipt.NewRootSHA256
	next.MinimumBundleSequence = receipt.NewBundleSequence
	next.CurrentBundleSHA256 = receipt.NewBundleSHA256
	next.RotationSequence = receipt.RotationSequence
	next.CurrentRotationSHA256 = receipt.RecoverySHA256
	raw, _ := CanonicalStateV3(next)
	if err = s.writeAtomic(raw); err != nil {
		return StateV3{}, err
	}
	return next, nil
}
func (s *Store) readStateV3() (StateV3, error) {
	raw, err := s.readRaw()
	if err != nil {
		return StateV3{}, err
	}
	return ParseCanonicalStateV3(raw)
}
func cloneStateV3(value StateV3) StateV3 {
	value.RevokedTargets = append([]RevokedTargetV3{}, value.RevokedTargets...)
	return value
}
func stateV3Equal(a, b StateV3) bool {
	rawA, errA := CanonicalStateV3(a)
	rawB, errB := CanonicalStateV3(b)
	return errA == nil && errB == nil && bytes.Equal(rawA, rawB)
}
func stateV4Equal(a, b StateV4) bool {
	rawA, errA := CanonicalStateV4(a)
	rawB, errB := CanonicalStateV4(b)
	return errA == nil && errB == nil && bytes.Equal(rawA, rawB)
}

const zeroStateDigest = "0000000000000000000000000000000000000000000000000000000000000000"

func stateV5Equal(a, b StateV5) bool {
	rawA, errA := CanonicalStateV5(a)
	rawB, errB := CanonicalStateV5(b)
	return errA == nil && errB == nil && bytes.Equal(rawA, rawB)
}
func cloneStateV5(value StateV5) StateV5 {
	value.RevokedTargets = append([]RevokedTargetV3{}, value.RevokedTargets...)
	value.ConsumedHandoffs = append([]ConsumedHandoffV4{}, value.ConsumedHandoffs...)
	return value
}
func stateV4IntoV5(base StateV5, value StateV4) StateV5 {
	base.RootSHA256 = value.RootSHA256
	base.EmergencyRootSHA256 = value.EmergencyRootSHA256
	base.MinimumBundleSequence = value.MinimumBundleSequence
	base.CurrentBundleSHA256 = value.CurrentBundleSHA256
	base.RotationSequence = value.RotationSequence
	base.CurrentRotationSHA256 = value.CurrentRotationSHA256
	base.RevocationSequence = value.RevocationSequence
	base.CurrentRevocationSHA256 = value.CurrentRevocationSHA256
	base.RevokedTargets = append([]RevokedTargetV3{}, value.RevokedTargets...)
	base.ConsumedHandoffs = append([]ConsumedHandoffV4{}, value.ConsumedHandoffs...)
	return base
}
func finalitytrustfloorSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func consumedHandoff(values []ConsumedHandoffV4, digest string) bool {
	index := sort.Search(len(values), func(i int) bool { return values[i].ChallengeSHA256 >= digest })
	return index < len(values) && values[index].ChallengeSHA256 == digest
}
func retainLiveHandoffs(values []ConsumedHandoffV4, now time.Time) []ConsumedHandoffV4 {
	result := make([]ConsumedHandoffV4, 0, len(values))
	for _, value := range values {
		expires, err := time.Parse("2006-01-02T15:04:05.000000Z", value.ExpiresAt)
		if err == nil && now.Before(expires) {
			result = append(result, value)
		}
	}
	return result
}
func stateV4ToV3(value StateV4) StateV3 {
	return StateV3{Schema: SchemaV3, RootSHA256: value.RootSHA256, EmergencyRootSHA256: value.EmergencyRootSHA256,
		MinimumBundleSequence: value.MinimumBundleSequence, CurrentBundleSHA256: value.CurrentBundleSHA256,
		RotationSequence: value.RotationSequence, CurrentRotationSHA256: value.CurrentRotationSHA256,
		RevocationSequence: value.RevocationSequence, CurrentRevocationSHA256: value.CurrentRevocationSHA256,
		RevokedTargets: append([]RevokedTargetV3{}, value.RevokedTargets...)}
}
func stateV3IntoV4(base StateV4, value StateV3) StateV4 {
	base.RootSHA256 = value.RootSHA256
	base.EmergencyRootSHA256 = value.EmergencyRootSHA256
	base.MinimumBundleSequence = value.MinimumBundleSequence
	base.CurrentBundleSHA256 = value.CurrentBundleSHA256
	base.RotationSequence = value.RotationSequence
	base.CurrentRotationSHA256 = value.CurrentRotationSHA256
	base.RevocationSequence = value.RevocationSequence
	base.CurrentRevocationSHA256 = value.CurrentRevocationSHA256
	base.RevokedTargets = append([]RevokedTargetV3{}, value.RevokedTargets...)
	return base
}
func applyAuthenticatedOperation(current StateV4, operation string, raw []byte, now time.Time) (StateV4, error) {
	v3 := stateV4ToV3(current)
	switch operation {
	case "commit-bundle":
		receipt, err := finalitytrust.ParseCanonicalReceiptV1(raw)
		if err != nil {
			return StateV4{}, fail(FailureState)
		}
		if receipt.RootSHA256 != v3.RootSHA256 || receipt.Sequence <= v3.MinimumBundleSequence || bundleReceiptRevoked(v3, receipt) {
			return StateV4{}, fail(FailureRollback)
		}
		if receipt.PreviousBundleSHA256 != v3.CurrentBundleSHA256 {
			return StateV4{}, fail(FailureConflict)
		}
		v3.MinimumBundleSequence, v3.CurrentBundleSHA256 = receipt.Sequence, receipt.BundleSHA256
	case "commit-rotation":
		receipt, err := finalitytrustrotation.ParseCanonicalReceiptV1(raw)
		if err != nil {
			return StateV4{}, fail(FailureState)
		}
		if !withinWindow(now, receipt.EffectiveAt, receipt.ExpiresAt) {
			return StateV4{}, fail(FailureRollback)
		}
		if receipt.OldRootSHA256 != v3.RootSHA256 || receipt.MinimumBundleSequence != v3.MinimumBundleSequence || receipt.CurrentBundleSHA256 != v3.CurrentBundleSHA256 {
			return StateV4{}, fail(FailureConflict)
		}
		if receipt.RotationSequence != v3.RotationSequence+1 || receipt.PreviousRotationSHA256 != v3.CurrentRotationSHA256 || receipt.RotationSHA256 == v3.CurrentRotationSHA256 || receipt.NewRootSHA256 == v3.RootSHA256 || rotationReceiptRevoked(v3, receipt) {
			return StateV4{}, fail(FailureRollback)
		}
		v3.RootSHA256, v3.RotationSequence, v3.CurrentRotationSHA256 = receipt.NewRootSHA256, receipt.RotationSequence, receipt.RotationSHA256
	case "commit-revocation":
		receipt, err := finalitytrustrevocation.ParseCanonicalReceiptV1(raw)
		if err != nil {
			return StateV4{}, fail(FailureState)
		}
		if !withinWindow(now, receipt.EffectiveAt, receipt.ExpiresAt) {
			return StateV4{}, fail(FailureRollback)
		}
		if receipt.ActiveRootSHA256 != v3.RootSHA256 || receipt.EmergencyRootSHA256 != v3.EmergencyRootSHA256 || receipt.MinimumBundleSequence != v3.MinimumBundleSequence || receipt.CurrentBundleSHA256 != v3.CurrentBundleSHA256 {
			return StateV4{}, fail(FailureConflict)
		}
		if receipt.RevocationSequence != v3.RevocationSequence+1 || receipt.PreviousRevocationSHA256 != v3.CurrentRevocationSHA256 || receipt.RevocationSHA256 == v3.CurrentRevocationSHA256 {
			return StateV4{}, fail(FailureRollback)
		}
		for _, target := range receipt.Targets {
			candidate := RevokedTargetV3{Kind: target.Kind, Value: target.Value}
			if !containsTarget(v3.RevokedTargets, candidate) {
				v3.RevokedTargets = append(v3.RevokedTargets, candidate)
			}
		}
		sort.Slice(v3.RevokedTargets, func(i, j int) bool { return targetKey(v3.RevokedTargets[i]) < targetKey(v3.RevokedTargets[j]) })
		if len(v3.RevokedTargets) > 1024 {
			return StateV4{}, fail(FailureState)
		}
		v3.RevocationSequence, v3.CurrentRevocationSHA256 = receipt.RevocationSequence, receipt.RevocationSHA256
	case "commit-recovery":
		receipt, err := finalitytrustrecovery.ParseCanonicalReceiptV1(raw)
		if err != nil {
			return StateV4{}, fail(FailureState)
		}
		if !withinWindow(now, receipt.EffectiveAt, receipt.ExpiresAt) {
			return StateV4{}, fail(FailureRollback)
		}
		if receipt.CompromisedRootSHA256 != v3.RootSHA256 || receipt.EmergencyRootSHA256 != v3.EmergencyRootSHA256 || receipt.PreviousBundleSequence != v3.MinimumBundleSequence || receipt.PreviousBundleSHA256 != v3.CurrentBundleSHA256 || receipt.RevocationSequence != v3.RevocationSequence || receipt.CurrentRevocationSHA256 != v3.CurrentRevocationSHA256 {
			return StateV4{}, fail(FailureConflict)
		}
		if receipt.RotationSequence != v3.RotationSequence+1 || receipt.PreviousRotationSHA256 != v3.CurrentRotationSHA256 || receipt.NewBundleSequence <= v3.MinimumBundleSequence || receipt.NewRootSHA256 == v3.RootSHA256 || receipt.RecoverySHA256 == v3.CurrentRotationSHA256 || !containsTarget(v3.RevokedTargets, RevokedTargetV3{"ROOT", v3.RootSHA256}) || recoveryReceiptRevoked(v3, receipt) {
			return StateV4{}, fail(FailureRollback)
		}
		v3.RootSHA256, v3.MinimumBundleSequence, v3.CurrentBundleSHA256 = receipt.NewRootSHA256, receipt.NewBundleSequence, receipt.NewBundleSHA256
		v3.RotationSequence, v3.CurrentRotationSHA256 = receipt.RotationSequence, receipt.RecoverySHA256
	default:
		return StateV4{}, fail(FailureState)
	}
	return stateV3IntoV4(current, v3), nil
}
func containsTarget(values []RevokedTargetV3, target RevokedTargetV3) bool {
	key := targetKey(target)
	index := sort.Search(len(values), func(i int) bool { return targetKey(values[i]) >= key })
	return index < len(values) && targetKey(values[index]) == key
}
func withinWindow(now time.Time, effectiveText, expiresText string) bool {
	effective, e1 := time.Parse("2006-01-02T15:04:05.000000Z", effectiveText)
	expires, e2 := time.Parse("2006-01-02T15:04:05.000000Z", expiresText)
	now = now.UTC().Truncate(time.Microsecond)
	return e1 == nil && e2 == nil && !now.Before(effective) && now.Before(expires)
}
func bundleReceiptRevoked(state StateV3, receipt finalitytrust.ReceiptV1) bool {
	if containsTarget(state.RevokedTargets, RevokedTargetV3{"ROOT", receipt.RootSHA256}) || containsTarget(state.RevokedTargets, RevokedTargetV3{"TRUST_BUNDLE", receipt.BundleSHA256}) || containsTarget(state.RevokedTargets, RevokedTargetV3{"VERIFIER_BUILD", receipt.VerifierBuildSHA256}) || containsTarget(state.RevokedTargets, RevokedTargetV3{"OBSERVER_MANIFEST", receipt.ObserverManifestSHA256}) {
		return true
	}
	for _, key := range receipt.SignerKeyIDs {
		if containsTarget(state.RevokedTargets, RevokedTargetV3{"ROOT_KEY", key}) {
			return true
		}
	}
	return false
}
func rotationReceiptRevoked(state StateV3, receipt finalitytrustrotation.ReceiptV1) bool {
	if containsTarget(state.RevokedTargets, RevokedTargetV3{"ROOT", receipt.OldRootSHA256}) || containsTarget(state.RevokedTargets, RevokedTargetV3{"TRUST_BUNDLE", receipt.CurrentBundleSHA256}) {
		return true
	}
	for _, key := range receipt.OldSignerKeyIDs {
		if containsTarget(state.RevokedTargets, RevokedTargetV3{"ROOT_KEY", key}) {
			return true
		}
	}
	return false
}
func recoveryReceiptRevoked(state StateV3, receipt finalitytrustrecovery.ReceiptV1) bool {
	if containsTarget(state.RevokedTargets, RevokedTargetV3{"ROOT", receipt.NewRootSHA256}) || containsTarget(state.RevokedTargets, RevokedTargetV3{"TRUST_BUNDLE", receipt.NewBundleSHA256}) || containsTarget(state.RevokedTargets, RevokedTargetV3{"VERIFIER_BUILD", receipt.VerifierBuildSHA256}) || containsTarget(state.RevokedTargets, RevokedTargetV3{"OBSERVER_MANIFEST", receipt.ObserverManifestSHA256}) {
		return true
	}
	for _, key := range receipt.NewRootSignerKeyIDs {
		if containsTarget(state.RevokedTargets, RevokedTargetV3{"ROOT_KEY", key}) {
			return true
		}
	}
	return false
}
func (s *Store) validateDirectory() error {
	info, err := s.dir.Stat()
	if err != nil {
		return fail(FailurePath)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || stat.Uid != s.uid || info.Mode().Perm()&0o022 != 0 {
		return fail(FailurePath)
	}
	return nil
}
func (s *Store) validateExisting(name string) error {
	info, err := s.root.Lstat(name)
	if err != nil {
		return fail(FailurePath)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != s.uid || info.Mode().Perm() != 0o600 {
		return fail(FailurePath)
	}
	return nil
}
func (s *Store) lock(ctx context.Context, kind int) (*os.File, error) {
	file, err := s.root.OpenFile(s.lockName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fail(FailurePath)
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fail(FailurePath)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != s.uid || info.Mode().Perm() != 0o600 {
		file.Close()
		return nil, fail(FailurePath)
	}
	for {
		if err = syscall.Flock(int(file.Fd()), kind|syscall.LOCK_NB); err == nil {
			return file, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			file.Close()
			return nil, fail(FailureIO)
		}
		select {
		case <-ctx.Done():
			file.Close()
			return nil, fail(FailureIO)
		case <-time.After(10 * time.Millisecond):
		}
	}
}
func unlockClose(file *os.File) { _ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN); _ = file.Close() }
func (s *Store) readState() (StateV1, error) {
	raw, err := s.readRaw()
	if err != nil {
		return StateV1{}, err
	}
	return ParseCanonicalStateV1(raw)
}
func (s *Store) readRaw() ([]byte, error) {
	file, err := s.root.Open(s.name)
	if err != nil {
		return nil, fail(FailureIO)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fail(FailureIO)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != s.uid || info.Mode().Perm() != 0o600 {
		return nil, fail(FailurePath)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximumStateBytes+1))
	if err != nil || len(raw) > maximumStateBytes {
		return nil, fail(FailureIO)
	}
	return raw, nil
}
func (s *Store) writeAtomic(raw []byte) error {
	if err := s.removeCrashTemp(); err != nil {
		return err
	}
	file, err := s.root.OpenFile(s.nextName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail(FailureIO)
	}
	ok := false
	defer func() {
		_ = file.Close()
		if !ok {
			_ = s.root.Remove(s.nextName)
		}
	}()
	if written, writeErr := file.Write(raw); writeErr != nil || written != len(raw) {
		return fail(FailureIO)
	}
	if file.Sync() != nil || file.Close() != nil {
		return fail(FailureIO)
	}
	if s.faultHook != nil {
		s.faultHook("after-next-sync")
	}
	if s.root.Rename(s.nextName, s.name) != nil {
		return fail(FailureIO)
	}
	if s.faultHook != nil {
		s.faultHook("after-rename")
	}
	if s.dir.Sync() != nil {
		return fail(FailureIO)
	}
	ok = true
	return nil
}
func (s *Store) removeCrashTemp() error {
	info, err := s.root.Lstat(s.nextName)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fail(FailurePath)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != s.uid || info.Mode().Perm() != 0o600 {
		return fail(FailurePath)
	}
	file, err := s.root.Open(s.nextName)
	if err != nil {
		return fail(FailurePath)
	}
	raw, readErr := io.ReadAll(io.LimitReader(file, maximumStateBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(raw) > maximumStateBytes || bytes.Equal(raw, nil) {
		return fail(FailurePath)
	}
	if _, parseErr := ParseCanonicalStateV1(raw); parseErr != nil {
		if _, parseV2Err := ParseCanonicalStateV2(raw); parseV2Err != nil {
			if _, parseV3Err := ParseCanonicalStateV3(raw); parseV3Err != nil {
				if _, parseV4Err := ParseCanonicalStateV4(raw); parseV4Err != nil {
					if _, parseV5Err := ParseCanonicalStateV5(raw); parseV5Err != nil {
						return fail(FailurePath)
					}
				}
			}
		}
	}
	if s.root.Remove(s.nextName) != nil {
		return fail(FailureIO)
	}
	return nil
}
