// Package heartbeat persists process dependency-heartbeat freshness.
package heartbeat

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const DefaultPath = "/tmp/w2cpay-heartbeat"

type Marker struct {
	path string
	now  func() time.Time
}

// New validates that path is an absolute regular-file target, verifies the
// parent directory is writable, and invalidates a marker left by an older
// process. No success timestamp is written during initialization.
func New(path string) (*Marker, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("heartbeat marker path cannot be empty")
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("heartbeat marker path must be absolute")
	}
	clean := filepath.Clean(path)
	if clean == string(filepath.Separator) || filepath.Base(clean) == "." {
		return nil, errors.New("heartbeat marker path must name a file")
	}

	parent := filepath.Dir(clean)
	parentInfo, err := os.Stat(parent)
	if err != nil {
		return nil, fmt.Errorf("stat heartbeat marker directory: %w", err)
	}
	if !parentInfo.IsDir() {
		return nil, errors.New("heartbeat marker parent is not a directory")
	}
	resolvedTemp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return nil, fmt.Errorf("resolve system temporary directory: %w", err)
	}
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return nil, fmt.Errorf("resolve heartbeat marker directory: %w", err)
	}
	relativeParent, err := filepath.Rel(resolvedTemp, resolvedParent)
	if err != nil || relativeParent == ".." || strings.HasPrefix(relativeParent, ".."+string(filepath.Separator)) || filepath.IsAbs(relativeParent) {
		return nil, errors.New("heartbeat marker must be inside the system temporary directory")
	}
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("existing heartbeat marker must be a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect heartbeat marker: %w", err)
	}

	probe, err := os.CreateTemp(parent, "."+filepath.Base(clean)+".probe-*")
	if err != nil {
		return nil, fmt.Errorf("heartbeat marker directory is not writable: %w", err)
	}
	probeName := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probeName)
		return nil, fmt.Errorf("close heartbeat marker probe: %w", err)
	}
	if err := os.Remove(probeName); err != nil {
		return nil, fmt.Errorf("remove heartbeat marker probe: %w", err)
	}
	if err := os.Remove(clean); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("invalidate previous heartbeat marker: %w", err)
	}

	return &Marker{path: clean, now: time.Now}, nil
}

func (m *Marker) Path() string {
	return m.path
}

// MarkSuccess atomically replaces the marker with the current Unix timestamp.
// Callers must invoke it only after all required dependency checks succeed.
func (m *Marker) MarkSuccess() error {
	if m == nil || m.now == nil || m.path == "" {
		return errors.New("heartbeat marker is not initialized")
	}
	parent := filepath.Dir(m.path)
	temporary, err := os.CreateTemp(parent, "."+filepath.Base(m.path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create heartbeat marker: %w", err)
	}
	temporaryName := temporary.Name()
	closed := false
	defer func() {
		if !closed {
			_ = temporary.Close()
		}
		_ = os.Remove(temporaryName)
	}()

	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("set heartbeat marker permissions: %w", err)
	}
	value := strconv.FormatInt(m.now().Unix(), 10) + "\n"
	if _, err := io.WriteString(temporary, value); err != nil {
		return fmt.Errorf("write heartbeat marker: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync heartbeat marker: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close heartbeat marker: %w", err)
	}
	closed = true
	if err := os.Rename(temporaryName, m.path); err != nil {
		return fmt.Errorf("publish heartbeat marker: %w", err)
	}
	return nil
}
