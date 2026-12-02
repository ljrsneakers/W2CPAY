package config

import (
	"strings"
	"testing"
)

func TestWorkerRejectsRelativeHeartbeatFile(t *testing.T) {
	setRequiredWorkerSecrets(t)
	t.Setenv("W2CPAY_DATABASE_URL", "postgres://worker:secret@postgres:5432/w2cpay")
	t.Setenv("W2CPAY_REDIS_ADDR", "redis:6379")
	t.Setenv("W2CPAY_HEARTBEAT_FILE", "tmp/heartbeat")

	_, err := Load(ComponentWorker)
	if err == nil || !strings.Contains(err.Error(), "W2CPAY_HEARTBEAT_FILE") {
		t.Fatalf("expected heartbeat path validation error, got %v", err)
	}
}

func TestWorkerAcceptsContainerHeartbeatDefault(t *testing.T) {
	setRequiredWorkerSecrets(t)
	t.Setenv("W2CPAY_DATABASE_URL", "postgres://worker:secret@postgres:5432/w2cpay")
	t.Setenv("W2CPAY_REDIS_ADDR", "redis:6379")

	cfg, err := Load(ComponentWorker)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HeartbeatFile != "/tmp/w2cpay-heartbeat" {
		t.Fatalf("heartbeat file = %q", cfg.HeartbeatFile)
	}
}
