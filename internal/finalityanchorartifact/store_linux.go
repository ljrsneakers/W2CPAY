//go:build linux

package finalityanchorartifact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	lockName = ".artifact.lock"
	nextName = ".artifact.next"
)

type Store struct {
	dir       *os.File
	root      *os.Root
	uid       uint32
	faultHook func(string)
}

func Open(path string, uid uint32) (*Store, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fail(FailurePath)
	}
	dir, err := os.Open(path)
	if err != nil {
		return nil, fail(FailurePath)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		dir.Close()
		return nil, fail(FailurePath)
	}
	s := &Store{dir: dir, root: root, uid: uid}
	if s.validateDirectory() != nil {
		s.Close()
		return nil, fail(FailurePath)
	}
	return s, nil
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

func (s *Store) Put(ctx context.Context, raw []byte) (string, error) {
	if s == nil || ctx == nil {
		return "", fail(FailurePath)
	}
	if len(raw) == 0 || len(raw) > maximumArtifact {
		return "", fail(FailureSize)
	}
	value := digest(raw)
	lock, err := s.lock(ctx)
	if err != nil {
		return "", err
	}
	defer unlock(lock)
	if err = s.validateDirectory(); err != nil {
		return "", err
	}
	if err = s.recoverNext(); err != nil {
		return "", err
	}
	if existing, readErr := s.read(value); readErr == nil {
		if !bytes.Equal(existing, raw) {
			return "", fail(FailureConflict)
		}
		return value, nil
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return "", readErr
	}
	file, err := s.root.OpenFile(nextName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fail(FailureIO)
	}
	written, writeErr := file.Write(raw)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || written != len(raw) || syncErr != nil || closeErr != nil {
		_ = s.root.Remove(nextName)
		return "", fail(FailureIO)
	}
	if s.faultHook != nil {
		s.faultHook("after-next-sync")
	}
	if err = s.root.Rename(nextName, artifactName(value)); err != nil {
		_ = s.root.Remove(nextName)
		return "", fail(FailureIO)
	}
	if s.faultHook != nil {
		s.faultHook("after-rename")
	}
	if err = s.dir.Sync(); err != nil {
		return "", fail(FailureIO)
	}
	return value, nil
}

func (s *Store) Get(ctx context.Context, value string) ([]byte, error) {
	if s == nil || ctx == nil {
		return nil, fail(FailurePath)
	}
	if !validDigest(value) {
		return nil, fail(FailureDigest)
	}
	lock, err := s.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock(lock)
	if err = s.validateDirectory(); err != nil {
		return nil, err
	}
	if err = s.recoverNext(); err != nil {
		return nil, err
	}
	return s.read(value)
}

func (s *Store) recoverNext() error {
	raw, err := s.readNamed(nextName, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	value := digest(raw)
	if existing, readErr := s.read(value); readErr == nil {
		if !bytes.Equal(existing, raw) {
			return fail(FailureConflict)
		}
		if s.root.Remove(nextName) != nil || s.dir.Sync() != nil {
			return fail(FailureIO)
		}
		return nil
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	if s.root.Rename(nextName, artifactName(value)) != nil || s.dir.Sync() != nil {
		return fail(FailureIO)
	}
	return nil
}

func (s *Store) read(value string) ([]byte, error) {
	return s.readNamed(artifactName(value), true)
}

func (s *Store) readNamed(name string, verifyName bool) ([]byte, error) {
	entry, err := s.root.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, fail(FailureIO)
	}
	entryStat, ok := entry.Sys().(*syscall.Stat_t)
	if !ok || !entry.Mode().IsRegular() || entryStat.Uid != s.uid || entry.Mode().Perm() != 0o600 {
		return nil, fail(FailurePath)
	}
	file, err := s.root.Open(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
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
	raw, err := io.ReadAll(io.LimitReader(file, maximumArtifact+1))
	if err != nil {
		return nil, fail(FailureIO)
	}
	if len(raw) == 0 || len(raw) > maximumArtifact {
		return nil, fail(FailureSize)
	}
	if verifyName && artifactName(digest(raw)) != name {
		return nil, fail(FailureConflict)
	}
	return raw, nil
}

func (s *Store) validateDirectory() error {
	info, err := s.dir.Stat()
	if err != nil {
		return fail(FailurePath)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || stat.Uid != s.uid || info.Mode().Perm() != 0o700 {
		return fail(FailurePath)
	}
	return nil
}

func (s *Store) lock(ctx context.Context) (*os.File, error) {
	file, err := s.root.OpenFile(lockName, os.O_RDWR|os.O_CREATE, 0o600)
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
		if err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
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

func unlock(file *os.File) {
	_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	_ = file.Close()
}
func artifactName(value string) string { return value + ".artifact" }
func digest(raw []byte) string         { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func validDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
