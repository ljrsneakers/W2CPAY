package config

import (
	"strings"
	"testing"
)

func TestWorkerRejectsHeartbeatIntervalOverThirtySeconds(t *testing.T) {
	setRequiredWorkerSecrets(t)
	t.Setenv("W2CPAY_DATABASE_URL", "postgres://worker:secret@postgres:5432/w2cpay")
	t.Setenv("W2CPAY_REDIS_ADDR", "redis:6379")
	t.Setenv("W2CPAY_HEARTBEAT_INTERVAL", "31s")

	_, err := Load(ComponentWorker)
	if err == nil || !strings.Contains(err.Error(), "must not exceed 30s") {
		t.Fatalf("expected worker heartbeat interval error, got %v", err)
	}
}

func TestWorkerAcceptsThirtySecondHeartbeatInterval(t *testing.T) {
	setRequiredWorkerSecrets(t)
	t.Setenv("W2CPAY_DATABASE_URL", "postgres://worker:secret@postgres:5432/w2cpay")
	t.Setenv("W2CPAY_REDIS_ADDR", "redis:6379")
	t.Setenv("W2CPAY_HEARTBEAT_INTERVAL", "30s")

	cfg, err := Load(ComponentWorker)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HeartbeatInterval.String() != "30s" {
		t.Fatalf("heartbeat interval = %s", cfg.HeartbeatInterval)
	}
}

func TestNonHeartbeatComponentRetainsExistingIntervalLimit(t *testing.T) {
	t.Setenv("W2CPAY_DATABASE_URL", "postgres://migrator:secret@postgres:5432/w2cpay")
	t.Setenv("W2CPAY_HEARTBEAT_INTERVAL", "5m")

	if _, err := Load(ComponentMigrate); err != nil {
		t.Fatalf("migrator should retain the general 10m limit: %v", err)
	}
}
