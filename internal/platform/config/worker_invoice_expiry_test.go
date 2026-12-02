package config

import (
	"strings"
	"testing"
	"time"
)

func TestWorkerInvoiceExpiryDefaults(t *testing.T) {
	setWorkerNoncePurgeInfrastructure(t, "development")
	cfg, err := Load(ComponentWorker)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.WipeSecrets()
	if cfg.Worker.InvoiceExpiryPollInterval != 10*time.Second ||
		cfg.Worker.InvoiceExpiryRunTimeout != 8*time.Second ||
		cfg.Worker.InvoiceExpiryBatchSize != 100 ||
		cfg.Worker.InvoiceExpiryInitialBackoff != time.Second {
		t.Fatalf("unexpected invoice expiry defaults: %#v", cfg.Worker)
	}
}

func TestWorkerRejectsUnsafeInvoiceExpiryConfiguration(t *testing.T) {
	tests := []struct {
		name     string
		variable string
		value    string
		fragment string
	}{
		{"poll too short", "W2CPAY_WORKER_INVOICE_EXPIRY_POLL_INTERVAL", "500ms", "POLL_INTERVAL"},
		{"run exceeds poll", "W2CPAY_WORKER_INVOICE_EXPIRY_RUN_TIMEOUT", "11s", "RUN_TIMEOUT"},
		{"run consumes shutdown", "W2CPAY_WORKER_INVOICE_EXPIRY_RUN_TIMEOUT", "20s", "SHUTDOWN_TIMEOUT"},
		{"batch zero", "W2CPAY_WORKER_INVOICE_EXPIRY_BATCH_SIZE", "0", "BATCH_SIZE"},
		{"batch too large", "W2CPAY_WORKER_INVOICE_EXPIRY_BATCH_SIZE", "101", "BATCH_SIZE"},
		{"backoff too short", "W2CPAY_WORKER_INVOICE_EXPIRY_INITIAL_BACKOFF", "50ms", "INITIAL_BACKOFF"},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			setWorkerNoncePurgeInfrastructure(t, "development")
			t.Setenv(testCase.variable, testCase.value)
			_, err := Load(ComponentWorker)
			if err == nil || !strings.Contains(err.Error(), testCase.fragment) {
				t.Fatalf("configuration error = %v", err)
			}
		})
	}
}
