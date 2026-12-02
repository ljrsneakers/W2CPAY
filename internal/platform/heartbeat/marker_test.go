package heartbeat

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMarkerInvalidatesOldValueAndWritesAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker-heartbeat")
	if err := os.WriteFile(path, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	marker, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("old marker was not invalidated: %v", err)
	}

	marker.now = func() time.Time { return time.Unix(1_785_254_400, 999) }
	if err := marker.MarkSuccess(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "1785254400\n" {
		t.Fatalf("marker contents = %q", data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if permissions := info.Mode().Perm(); permissions != 0o600 {
			t.Fatalf("marker permissions = %o", permissions)
		}
	}

	marker.now = func() time.Time { return time.Unix(1_785_254_415, 0) }
	if err := marker.MarkSuccess(); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "1785254415\n" {
		t.Fatalf("updated marker contents = %q", data)
	}
}

func TestNewRejectsUnsafeTargets(t *testing.T) {
	for _, path := range []string{"", "relative/heartbeat"} {
		if _, err := New(path); err == nil {
			t.Errorf("New(%q) accepted invalid path", path)
		}
	}

	directory := t.TempDir()
	if _, err := New(directory); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("directory target error = %v", err)
	}
}
