package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadRateIngestorDefaults(t *testing.T) {
	t.Setenv(
		"W2CPAY_DATABASE_URL",
		"postgres://w2cpay_rate_ingestor_login:secret@postgres:5432/w2cpay",
	)

	cfg, err := Load(ComponentRateIngestor)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Component != ComponentRateIngestor ||
		cfg.Database.ApplicationName != "w2cpay/rate-ingestor" ||
		cfg.RateIngestor.PollInterval != 5*time.Second ||
		cfg.RateIngestor.RunTimeout != 4*time.Second ||
		cfg.RateIngestor.BatchSize != 32 ||
		cfg.RateIngestor.MaxResponseSize != 64<<10 {
		t.Fatalf("unexpected rate ingestor defaults: %+v", cfg)
	}
}

func TestProductionRateIngestorRequiresDedicatedDatabasePrincipal(
	t *testing.T,
) {
	t.Setenv("W2CPAY_ENVIRONMENT", "production")
	t.Setenv(
		"W2CPAY_DATABASE_URL",
		"postgres://w2cpay_worker_login:secret@postgres:5432/w2cpay",
	)

	_, err := Load(ComponentRateIngestor)
	if err == nil ||
		!strings.Contains(err.Error(), "w2cpay_rate_ingestor_login") {
		t.Fatalf("database boundary error = %v", err)
	}
}

func TestRateIngestorDoesNotRequireRedisOrEncryptionKeys(t *testing.T) {
	t.Setenv(
		"W2CPAY_DATABASE_URL",
		"postgres://w2cpay_rate_ingestor_login:secret@postgres:5432/w2cpay",
	)
	t.Setenv("W2CPAY_REDIS_ADDR", "not-used")

	if _, err := Load(ComponentRateIngestor); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestRateIngestorRejectsUnsafeRuntimeLimits(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
		want  string
	}{
		{
			name:  "poll too short",
			key:   "W2CPAY_RATE_INGESTOR_POLL_INTERVAL",
			value: "999ms",
			want:  "POLL_INTERVAL",
		},
		{
			name:  "run exceeds poll",
			key:   "W2CPAY_RATE_INGESTOR_RUN_TIMEOUT",
			value: "6s",
			want:  "must not exceed",
		},
		{
			name:  "empty batch",
			key:   "W2CPAY_RATE_INGESTOR_BATCH_SIZE",
			value: "0",
			want:  "BATCH_SIZE",
		},
		{
			name:  "oversized batch",
			key:   "W2CPAY_RATE_INGESTOR_BATCH_SIZE",
			value: "101",
			want:  "BATCH_SIZE",
		},
		{
			name:  "oversized response",
			key:   "W2CPAY_RATE_INGESTOR_MAX_RESPONSE_BYTES",
			value: "1048577",
			want:  "MAX_RESPONSE_BYTES",
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Setenv(
				"W2CPAY_DATABASE_URL",
				"postgres://w2cpay_rate_ingestor_login:secret@postgres:5432/w2cpay",
			)
			t.Setenv(testCase.key, testCase.value)

			_, err := Load(ComponentRateIngestor)
			if err == nil ||
				!strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("validation error = %v", err)
			}
		})
	}
}
