package heartbeat

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewRejectsTargetOutsideSystemTemporaryDirectory(t *testing.T) {
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(workingDirectory, "must-not-be-created-heartbeat")
	if _, err := New(target); err == nil || !strings.Contains(err.Error(), "system temporary directory") {
		t.Fatalf("safe-root error = %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("unsafe target was touched: %v", err)
	}
}
