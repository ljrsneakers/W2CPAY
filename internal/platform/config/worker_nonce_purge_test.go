package config

import (
	"strings"
	"testing"
	"time"
)

func TestWorkerNoncePurgeDefaults(t *testing.T) {
	setWorkerNoncePurgeInfrastructure(t, "development")

	cfg, err := Load(ComponentWorker)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Worker.APINoncePurgeInterval != time.Minute ||
		cfg.Worker.APINoncePurgeRunTimeout != 5*time.Second ||
		cfg.Worker.APINoncePurgeBatchSize != 1000 ||
		cfg.Worker.APINoncePurgeMaxBatches != 10 ||
		cfg.Worker.WebhookPollInterval != time.Second ||
		cfg.Worker.WebhookRunTimeout != 12*time.Second ||
		cfg.Worker.WebhookBatchSize != 32 ||
		cfg.Worker.WebhookMaxConcurrency != 4 ||
		cfg.Worker.WebhookLeaseDuration != 30*time.Second ||
		cfg.Worker.WebhookConnectTimeout != 3*time.Second ||
		cfg.Worker.WebhookRequestTimeout != 8*time.Second ||
		cfg.Worker.WebhookMaxResponseBytes != 64<<10 ||
		cfg.Worker.WebhookMaxRedirects != 1 {
		t.Fatalf("unexpected Worker defaults: %+v", cfg.Worker)
	}
}

func TestWorkerWebhookRejectsUnsafeConfiguration(t *testing.T) {
	testCases := []struct {
		name     string
		variable string
		value    string
		want     string
	}{
		{"poll too short", "W2CPAY_WORKER_WEBHOOK_POLL_INTERVAL", "999ms", "POLL_INTERVAL"},
		{"run too short", "W2CPAY_WORKER_WEBHOOK_RUN_TIMEOUT", "999ms", "RUN_TIMEOUT"},
		{"run consumes shutdown", "W2CPAY_WORKER_WEBHOOK_RUN_TIMEOUT", "20s", "SHUTDOWN_TIMEOUT"},
		{"batch zero", "W2CPAY_WORKER_WEBHOOK_BATCH_SIZE", "0", "BATCH_SIZE"},
		{"concurrency exceeds batch", "W2CPAY_WORKER_WEBHOOK_MAX_CONCURRENCY", "33", "MAX_CONCURRENCY"},
		{"lease not fenced", "W2CPAY_WORKER_WEBHOOK_LEASE_DURATION", "12s", "LEASE_DURATION"},
		{"connect too long", "W2CPAY_WORKER_WEBHOOK_CONNECT_TIMEOUT", "6s", "CONNECT_TIMEOUT"},
		{"request exceeds run", "W2CPAY_WORKER_WEBHOOK_REQUEST_TIMEOUT", "13s", "REQUEST_TIMEOUT"},
		{"response too large", "W2CPAY_WORKER_WEBHOOK_MAX_RESPONSE_BYTES", "65537", "MAX_RESPONSE_BYTES"},
		{"redirects too many", "W2CPAY_WORKER_WEBHOOK_MAX_REDIRECTS", "2", "MAX_REDIRECTS"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			setWorkerNoncePurgeInfrastructure(t, "development")
			t.Setenv(testCase.variable, testCase.value)
			_, err := Load(ComponentWorker)
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("configuration error = %v", err)
			}
		})
	}
}

func TestWorkerNoncePurgeRejectsUnsafeConfiguration(t *testing.T) {
	testCases := []struct {
		name     string
		variable string
		value    string
		want     string
	}{
		{
			name:     "interval too short",
			variable: "W2CPAY_WORKER_API_NONCE_PURGE_INTERVAL",
			value:    "9s",
			want:     "INTERVAL",
		},
		{
			name:     "interval too long",
			variable: "W2CPAY_WORKER_API_NONCE_PURGE_INTERVAL",
			value:    "6m",
			want:     "INTERVAL",
		},
		{
			name:     "timeout too short",
			variable: "W2CPAY_WORKER_API_NONCE_PURGE_RUN_TIMEOUT",
			value:    "99ms",
			want:     "RUN_TIMEOUT",
		},
		{
			name:     "timeout exceeds interval",
			variable: "W2CPAY_WORKER_API_NONCE_PURGE_RUN_TIMEOUT",
			value:    "61s",
			want:     "must not exceed",
		},
		{
			name:     "timeout consumes shutdown budget",
			variable: "W2CPAY_WORKER_API_NONCE_PURGE_RUN_TIMEOUT",
			value:    "20s",
			want:     "shorter than W2CPAY_SHUTDOWN_TIMEOUT",
		},
		{
			name:     "batch zero",
			variable: "W2CPAY_WORKER_API_NONCE_PURGE_BATCH_SIZE",
			value:    "0",
			want:     "BATCH_SIZE",
		},
		{
			name:     "batch too large",
			variable: "W2CPAY_WORKER_API_NONCE_PURGE_BATCH_SIZE",
			value:    "10001",
			want:     "BATCH_SIZE",
		},
		{
			name:     "max batches zero",
			variable: "W2CPAY_WORKER_API_NONCE_PURGE_MAX_BATCHES",
			value:    "0",
			want:     "MAX_BATCHES",
		},
		{
			name:     "max batches too large",
			variable: "W2CPAY_WORKER_API_NONCE_PURGE_MAX_BATCHES",
			value:    "101",
			want:     "MAX_BATCHES",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			setWorkerNoncePurgeInfrastructure(t, "development")
			t.Setenv(testCase.variable, testCase.value)

			_, err := Load(ComponentWorker)
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("configuration error = %v", err)
			}
		})
	}
}

func TestStagingAndProductionRequireDedicatedWorkerDatabaseLogin(t *testing.T) {
	for _, environment := range []string{"staging", "production"} {
		t.Run(environment+" rejects shared login", func(t *testing.T) {
			setWorkerNoncePurgeInfrastructure(t, environment)
			t.Setenv(
				"W2CPAY_DATABASE_URL",
				"postgres://w2cpay_api_login:secret@postgres:5432/w2cpay",
			)

			_, err := Load(ComponentWorker)
			if err == nil ||
				!strings.Contains(err.Error(), "w2cpay_worker_login") {
				t.Fatalf("database boundary error = %v", err)
			}
		})

		t.Run(environment+" accepts dedicated login", func(t *testing.T) {
			setWorkerNoncePurgeInfrastructure(t, environment)
			if _, err := Load(ComponentWorker); err != nil {
				t.Fatalf("dedicated Worker login rejected: %v", err)
			}
		})
	}
}

func setWorkerNoncePurgeInfrastructure(t *testing.T, environment string) {
	t.Helper()
	setRequiredWorkerSecrets(t)
	t.Setenv("W2CPAY_ENVIRONMENT", environment)
	t.Setenv(
		"W2CPAY_DATABASE_URL",
		"postgres://w2cpay_worker_login:secret@postgres:5432/w2cpay",
	)
	t.Setenv("W2CPAY_REDIS_ADDR", "redis:6379")
}
