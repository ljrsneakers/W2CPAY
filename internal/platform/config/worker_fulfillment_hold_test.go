package config

import (
	"strings"
	"testing"
	"time"
)

func TestWorkerFulfillmentHoldDefaults(t *testing.T) {
	setWorkerNoncePurgeInfrastructure(t, "development")
	cfg, err := Load(ComponentWorker)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.WipeSecrets()
	if cfg.Worker.FulfillmentHoldPollInterval != 10*time.Second ||
		cfg.Worker.FulfillmentHoldRunTimeout != 8*time.Second ||
		cfg.Worker.FulfillmentHoldBatchSize != 100 ||
		cfg.Worker.FulfillmentHoldInitialBackoff != time.Second {
		t.Fatalf("unexpected hold defaults: %#v", cfg.Worker)
	}
}

func TestWorkerRejectsUnsafeFulfillmentHoldConfiguration(t *testing.T) {
	tests := []struct{ name, value, fragment string }{
		{"W2CPAY_WORKER_FULFILLMENT_HOLD_POLL_INTERVAL", "500ms", "POLL_INTERVAL"},
		{"W2CPAY_WORKER_FULFILLMENT_HOLD_RUN_TIMEOUT", "11s", "RUN_TIMEOUT"},
		{"W2CPAY_WORKER_FULFILLMENT_HOLD_BATCH_SIZE", "101", "BATCH_SIZE"},
		{"W2CPAY_WORKER_FULFILLMENT_HOLD_INITIAL_BACKOFF", "50ms", "INITIAL_BACKOFF"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setWorkerNoncePurgeInfrastructure(t, "development")
			t.Setenv(tt.name, tt.value)
			_, err := Load(ComponentWorker)
			if err == nil || !strings.Contains(err.Error(), tt.fragment) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}
