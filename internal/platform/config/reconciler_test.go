package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

const validReconcilerDatabaseURL = "postgres://w2cpay_reconciler_login:secret@postgres:5432/w2cpay"

func TestLoadReconcilerDefaultsWithoutUnrelatedSecrets(t *testing.T) {
	unsetEnv(
		t,
		"W2CPAY_DATABASE_URL_FILE",
		"W2CPAY_REDIS_ADDR",
		"W2CPAY_REDIS_ADDR_FILE",
		"W2CPAY_CONFIG_ENCRYPTION_KEY",
		"W2CPAY_CONFIG_ENCRYPTION_KEY_FILE",
		"W2CPAY_JWT_SIGNING_KEY",
		"W2CPAY_JWT_SIGNING_KEY_FILE",
	)
	t.Setenv("W2CPAY_DATABASE_URL", validReconcilerDatabaseURL)

	cfg, err := Load(ComponentReconciler)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Component != ComponentReconciler ||
		cfg.Database.ApplicationName != "w2cpay/reconciler" ||
		cfg.Reconciler.PollInterval != 10*time.Second ||
		cfg.Reconciler.RunTimeout != 8*time.Second ||
		cfg.Reconciler.BatchSize != 100 ||
		cfg.Reconciler.InitialBackoff != time.Second {
		t.Fatalf("unexpected reconciler defaults: %+v", cfg)
	}
	if cfg.Redis.Address != "" ||
		len(cfg.Secrets.ConfigEncryptionKey) != 0 ||
		len(cfg.Secrets.JWTSigningKey) != 0 ||
		len(cfg.Secrets.AuthRateLimitKey) != 0 ||
		len(cfg.Secrets.APIKeyKEKs) != 0 ||
		cfg.APIKeySecrets.ActiveKEKVersion != 0 {
		t.Fatal("reconciler loaded Redis or application secret material")
	}
}

func TestLoadReconcilerFailsClosedWithoutDatabaseURL(t *testing.T) {
	unsetEnv(
		t,
		"W2CPAY_DATABASE_URL",
		"W2CPAY_DATABASE_URL_FILE",
	)

	_, err := Load(ComponentReconciler)
	if err == nil ||
		!strings.Contains(err.Error(), "W2CPAY_DATABASE_URL") {
		t.Fatalf("missing database error = %v", err)
	}
}

func TestProductionReconcilerRequiresDedicatedDatabasePrincipal(
	t *testing.T,
) {
	unsetEnv(t, "W2CPAY_DATABASE_URL_FILE")
	t.Setenv("W2CPAY_ENVIRONMENT", "production")
	t.Setenv(
		"W2CPAY_DATABASE_URL",
		"postgres://w2cpay_matcher_login:secret@postgres:5432/w2cpay",
	)

	_, err := Load(ComponentReconciler)
	if err == nil ||
		!strings.Contains(err.Error(), "w2cpay_reconciler_login") {
		t.Fatalf("database boundary error = %v", err)
	}
}

func TestReconcilerRejectsInvalidSchedulerEnvironment(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
		want  string
	}{
		{
			name:  "invalid poll duration",
			key:   "W2CPAY_RECONCILER_POLL_INTERVAL",
			value: "not-a-duration",
			want:  "RECONCILER_POLL_INTERVAL",
		},
		{
			name:  "run exceeds poll",
			key:   "W2CPAY_RECONCILER_RUN_TIMEOUT",
			value: "11s",
			want:  "must not exceed",
		},
		{
			name:  "zero batch",
			key:   "W2CPAY_RECONCILER_BATCH_SIZE",
			value: "0",
			want:  "RECONCILER_BATCH_SIZE",
		},
		{
			name:  "batch above database ceiling",
			key:   "W2CPAY_RECONCILER_BATCH_SIZE",
			value: "101",
			want:  "between 1 and 100",
		},
		{
			name:  "invalid batch text",
			key:   "W2CPAY_RECONCILER_BATCH_SIZE",
			value: "many",
			want:  "RECONCILER_BATCH_SIZE",
		},
		{
			name:  "backoff exceeds poll",
			key:   "W2CPAY_RECONCILER_INITIAL_BACKOFF",
			value: "11s",
			want:  "RECONCILER_INITIAL_BACKOFF",
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			unsetEnv(t, "W2CPAY_DATABASE_URL_FILE")
			t.Setenv("W2CPAY_DATABASE_URL", validReconcilerDatabaseURL)
			t.Setenv(testCase.key, testCase.value)

			_, err := Load(ComponentReconciler)
			if err == nil ||
				!strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("validation error = %v", err)
			}
		})
	}
}

func TestReconcilerDatabaseURLFileConflictFailsClosed(t *testing.T) {
	file := t.TempDir() + string(os.PathSeparator) + "database-url"
	if err := os.WriteFile(
		file,
		[]byte(validReconcilerDatabaseURL),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	t.Setenv("W2CPAY_DATABASE_URL", validReconcilerDatabaseURL)
	t.Setenv("W2CPAY_DATABASE_URL_FILE", file)

	_, err := Load(ComponentReconciler)
	if err == nil || !strings.Contains(err.Error(), "cannot both be set") {
		t.Fatalf("direct/file conflict error = %v", err)
	}
}
