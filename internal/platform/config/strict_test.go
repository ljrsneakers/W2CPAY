package config

import (
	"strings"
	"testing"
)

func TestLoadRejectsInvalidBoolean(t *testing.T) {
	setRequiredAPISecrets(t)
	t.Setenv("W2CPAY_DATABASE_URL", "postgres://app:secret@postgres:5432/w2cpay")
	t.Setenv("W2CPAY_REDIS_ADDR", "redis:6379")
	t.Setenv("W2CPAY_REDIS_TLS", "sometimes")

	_, err := Load(ComponentAPI)
	if err == nil || !strings.Contains(err.Error(), "W2CPAY_REDIS_TLS") {
		t.Fatalf("expected strict boolean error, got %v", err)
	}
}

func TestMigrationIgnoresUnusedRedisAddress(t *testing.T) {
	t.Setenv("W2CPAY_DATABASE_URL", "postgres://migrator:secret@postgres:5432/w2cpay")
	t.Setenv("W2CPAY_REDIS_ADDR", "not-used-by-migrator")

	if _, err := Load(ComponentMigrate); err != nil {
		t.Fatalf("unused Redis endpoint should not affect migrator: %v", err)
	}
}
