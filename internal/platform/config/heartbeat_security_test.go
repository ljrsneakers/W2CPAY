package config

import (
	"strings"
	"testing"
)

func TestWorkerRejectsHeartbeatOutsideTemporaryDirectory(t *testing.T) {
	setRequiredWorkerSecrets(t)
	t.Setenv("W2CPAY_DATABASE_URL", "postgres://worker:secret@postgres:5432/w2cpay")
	t.Setenv("W2CPAY_REDIS_ADDR", "redis:6379")
	t.Setenv("W2CPAY_HEARTBEAT_FILE", "/etc/w2cpay-heartbeat")

	_, err := Load(ComponentWorker)
	if err == nil || !strings.Contains(err.Error(), "temporary directory") {
		t.Fatalf("expected safe-root validation error, got %v", err)
	}
}
