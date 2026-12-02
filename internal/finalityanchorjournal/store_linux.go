//go:build linux

package finalityanchorjournal

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type Store struct {
	dir                      *os.File
	root                     *os.Root
	name, lockName, nextName string
	uid                      uint32
	clock                    func() time.Time
	faultHook                func(string)
}

func Create(path string, uid uint32, initial RecordV1) (*Store, error) {
	if validateRecord(initial) != nil || initial.Sequence != 1 || initial.Phase != PhaseCreated {
		return nil, fail(FailureRecord)
	}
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
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return nil, fail(FailurePath)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || stat.Uid != uid || info.Mode().Perm()&0o022 != 0 {
		return nil, fail(FailurePath)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fail(FailurePath)
	}
	defer root.Close()
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fail(FailureConflict)
	}
	raw, _ := CanonicalRecordV1(initial)
	written, writeErr := file.Write(raw)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || written != len(raw) || syncErr != nil || closeErr != nil || dir.Sync() != nil {
		_ = root.Remove(name)
		return nil, fail(FailureIO)
	}
	return Open(path, uid)
}

func Open(path string, uid uint32) (*Store, error) {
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
	store := &Store{dir: dir, root: root, name: name, lockName: name + ".lock", nextName: name + ".next", uid: uid, clock: time.Now}
	if store.validateDirectory() != nil || store.validateFile(name) != nil {
		store.Close()
		return nil, fail(FailurePath)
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
func (s *Store) Load(ctx context.Context) (RecordV1, error) {
	lock, err := s.lock(ctx, syscall.LOCK_SH)
	if err != nil {
		return RecordV1{}, err
	}
	defer unlock(lock)
	return s.read()
}
func (s *Store) Advance(ctx context.Context, expected, next RecordV1) (RecordV1, error) {
	if validateRecord(expected) != nil || validateRecord(next) != nil {
		return RecordV1{}, fail(FailureRecord)
	}
	lock, err := s.lock(ctx, syscall.LOCK_EX)
	if err != nil {
		return RecordV1{}, err
	}
	defer unlock(lock)
	current, err := s.read()
	if err != nil {
		return RecordV1{}, err
	}
	if !recordEqual(current, expected) {
		return RecordV1{}, fail(FailureConflict)
	}
	if validateTransition(current, next, s.clock()) != nil {
		return RecordV1{}, fail(FailureTransition)
	}
	raw, _ := CanonicalRecordV1(next)
	if err = s.writeAtomic(raw); err != nil {
		return RecordV1{}, err
	}
	return next, nil
}
func Next(current RecordV1, phase Phase, digestValue, failureClass string, now time.Time) (RecordV1, error) {
	next := current
	next.Sequence = current.Sequence + 1
	next.Phase = phase
	next.UpdatedAt = formatTime(now)
	next.PreviousRecordSHA256 = current.RecordSHA256
	next.FailureClass = failureClass
	switch phase {
	case PhaseRemotePrepared:
		next.PrepareSHA256 = digestValue
	case PhaseLocalCommitted:
		next.PendingFloorSHA256 = digestValue
	case PhaseRemoteFinalized:
		next.NextCheckpointSHA256 = digestValue
	case PhaseLocalFinalized:
		next.FinalizedFloorSHA256 = digestValue
	}
	next.RecordSHA256 = recordDigest(next)
	if validateTransition(current, next, now) != nil {
		return RecordV1{}, fail(FailureTransition)
	}
	return next, nil
}
func validateTransition(current, next RecordV1, now time.Time) error {
	updated, updatedOK := parseTime(next.UpdatedAt)
	now = now.UTC().Truncate(time.Microsecond)
	if validateRecord(next) != nil || !updatedOK || updated.After(now.Add(2*time.Second)) || next.Schema != current.Schema || next.OperationID != current.OperationID || next.IdempotencyKey != current.IdempotencyKey || next.Operation != current.Operation || next.ExpectedFloorSHA256 != current.ExpectedFloorSHA256 || next.CurrentCheckpointSHA256 != current.CurrentCheckpointSHA256 || next.HandoffReceiptSHA256 != current.HandoffReceiptSHA256 || next.CreatedAt != current.CreatedAt || next.Sequence != current.Sequence+1 || next.PreviousRecordSHA256 != current.RecordSHA256 || current.Phase == PhaseLocalFinalized || current.Phase == PhaseManualReview {
		return fail(FailureTransition)
	}
	if current.PrepareSHA256 != zeroDigest && next.PrepareSHA256 != current.PrepareSHA256 || current.PendingFloorSHA256 != zeroDigest && next.PendingFloorSHA256 != current.PendingFloorSHA256 || current.NextCheckpointSHA256 != zeroDigest && next.NextCheckpointSHA256 != current.NextCheckpointSHA256 || current.FinalizedFloorSHA256 != zeroDigest && next.FinalizedFloorSHA256 != current.FinalizedFloorSHA256 {
		return fail(FailureTransition)
	}
	if next.Phase == PhaseManualReview {
		return nil
	}
	order := map[Phase]Phase{PhaseCreated: PhaseRemotePrepared, PhaseRemotePrepared: PhaseLocalCommitted, PhaseLocalCommitted: PhaseRemoteFinalized, PhaseRemoteFinalized: PhaseLocalFinalized}
	if order[current.Phase] != next.Phase || next.FailureClass != "" {
		return fail(FailureTransition)
	}
	return nil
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
func (s *Store) validateFile(name string) error {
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
	stat, ok := info.Sys().(*syscall.Stat_t)
	if err != nil || !ok || !info.Mode().IsRegular() || stat.Uid != s.uid || info.Mode().Perm() != 0o600 {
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
func unlock(file *os.File) { _ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN); _ = file.Close() }
func (s *Store) read() (RecordV1, error) {
	file, err := s.root.Open(s.name)
	if err != nil {
		return RecordV1{}, fail(FailureIO)
	}
	defer file.Close()
	info, err := file.Stat()
	stat, ok := info.Sys().(*syscall.Stat_t)
	if err != nil || !ok || !info.Mode().IsRegular() || stat.Uid != s.uid || info.Mode().Perm() != 0o600 {
		return RecordV1{}, fail(FailurePath)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximumRecord+1))
	if err != nil || len(raw) > maximumRecord {
		return RecordV1{}, fail(FailureIO)
	}
	return ParseCanonicalRecordV1(raw)
}
func (s *Store) writeAtomic(raw []byte) error {
	if err := s.removeTemp(); err != nil {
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
	written, writeErr := file.Write(raw)
	if writeErr != nil || written != len(raw) || file.Sync() != nil || file.Close() != nil {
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
func (s *Store) removeTemp() error {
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
	raw, readErr := io.ReadAll(io.LimitReader(file, maximumRecord+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(raw) > maximumRecord || bytes.Equal(raw, nil) {
		return fail(FailurePath)
	}
	if _, err = ParseCanonicalRecordV1(raw); err != nil {
		return fail(FailurePath)
	}
	if s.root.Remove(s.nextName) != nil {
		return fail(FailureIO)
	}
	return nil
}
func recordEqual(a, b RecordV1) bool {
	rawA, errA := CanonicalRecordV1(a)
	rawB, errB := CanonicalRecordV1(b)
	return errA == nil && errB == nil && bytes.Equal(rawA, rawB)
}
