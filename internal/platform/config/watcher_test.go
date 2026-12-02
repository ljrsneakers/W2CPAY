package config

import (
	"strings"
	"testing"
	"time"
)

const validWatcherDatabaseURL = "postgres://w2cpay_watcher_login:secret@postgres:5432/w2cpay"

func TestLoadWatcherDefaults(t *testing.T) {
	unsetEnv(
		t,
		"W2CPAY_DATABASE_URL_FILE",
		"W2CPAY_REDIS_ADDR",
		"W2CPAY_REDIS_ADDR_FILE",
		"W2CPAY_CONFIG_ENCRYPTION_KEY",
		"W2CPAY_CONFIG_ENCRYPTION_KEY_FILE",
	)
	t.Setenv("W2CPAY_DATABASE_URL", validWatcherDatabaseURL)
	t.Setenv("W2CPAY_DISCOVERY_COLLECTOR_SLOT", "A")

	cfg, err := Load(ComponentWatcher)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Component != ComponentWatcher ||
		cfg.Database.ApplicationName != "w2cpay/watcher" ||
		cfg.Watcher.PollInterval != 5*time.Second ||
		cfg.Watcher.RunTimeout != 15*time.Second ||
		cfg.Watcher.BlockWindow != 16 ||
		cfg.Watcher.MaxConcurrency != 4 ||
		cfg.Watcher.MaxResponseSize != 2<<20 ||
		cfg.Watcher.MaxCursorLag != 120 {
		t.Fatalf("unexpected watcher defaults: %+v", cfg)
	}
}

func TestWatcherDoesNotRequireRedisOrEncryptionKeys(t *testing.T) {
	unsetEnv(
		t,
		"W2CPAY_DATABASE_URL_FILE",
		"W2CPAY_REDIS_ADDR",
		"W2CPAY_REDIS_ADDR_FILE",
		"W2CPAY_CONFIG_ENCRYPTION_KEY",
		"W2CPAY_CONFIG_ENCRYPTION_KEY_FILE",
	)
	t.Setenv("W2CPAY_DATABASE_URL", validWatcherDatabaseURL)
	t.Setenv("W2CPAY_DISCOVERY_COLLECTOR_SLOT", "B")

	if _, err := Load(ComponentWatcher); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestDiscoveryCollectorUsesDedicatedSchedulerVariables(t *testing.T) {
	unsetEnv(t, "W2CPAY_DATABASE_URL_FILE")
	t.Setenv("W2CPAY_DATABASE_URL", validWatcherDatabaseURL)
	t.Setenv("W2CPAY_DISCOVERY_COLLECTOR_SLOT", "A")
	t.Setenv("W2CPAY_DISCOVERY_COLLECTOR_POLL_INTERVAL", "7s")
	t.Setenv("W2CPAY_DISCOVERY_COLLECTOR_RUN_TIMEOUT", "11s")
	t.Setenv("W2CPAY_DISCOVERY_COLLECTOR_BATCH_SIZE", "9")
	cfg, err := Load(ComponentDiscoveryCollector)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Watcher.PollInterval != 7*time.Second || cfg.Watcher.RunTimeout != 11*time.Second || cfg.Watcher.BlockWindow != 9 || cfg.Database.ApplicationName != "w2cpay/discovery-collector" {
		t.Fatalf("collector config = %+v", cfg.Watcher)
	}
}

func TestProductionWatcherRequiresDedicatedDatabasePrincipal(t *testing.T) {
	unsetEnv(t, "W2CPAY_DATABASE_URL_FILE")
	t.Setenv("W2CPAY_ENVIRONMENT", "production")
	t.Setenv("W2CPAY_DISCOVERY_COLLECTOR_SLOT", "A")
	t.Setenv(
		"W2CPAY_DATABASE_URL",
		"postgres://w2cpay_worker_login:secret@postgres:5432/w2cpay",
	)

	_, err := Load(ComponentWatcher)
	if err == nil || !strings.Contains(err.Error(), "w2cpay_discovery_*") {
		t.Fatalf("database boundary error = %v", err)
	}
}

func TestWatcherRejectsUnsafeRuntimeLimits(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
		want  string
	}{
		{
			name:  "poll too short",
			key:   "W2CPAY_WATCHER_POLL_INTERVAL",
			value: "999ms",
			want:  "POLL_INTERVAL",
		},
		{
			name:  "run exceeds shutdown",
			key:   "W2CPAY_WATCHER_RUN_TIMEOUT",
			value: "20s",
			want:  "shorter than",
		},
		{
			name:  "empty block window",
			key:   "W2CPAY_WATCHER_BLOCK_WINDOW",
			value: "0",
			want:  "BLOCK_WINDOW",
		},
		{
			name:  "concurrency exceeds window",
			key:   "W2CPAY_WATCHER_MAX_CONCURRENCY",
			value: "17",
			want:  "MAX_CONCURRENCY",
		},
		{
			name:  "response too small",
			key:   "W2CPAY_WATCHER_MAX_RESPONSE_BYTES",
			value: "65535",
			want:  "MAX_RESPONSE_BYTES",
		},
		{
			name:  "invalid cursor lag",
			key:   "W2CPAY_WATCHER_MAX_CURSOR_LAG_BLOCKS",
			value: "0",
			want:  "MAX_CURSOR_LAG_BLOCKS",
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			unsetEnv(t, "W2CPAY_DATABASE_URL_FILE")
			t.Setenv("W2CPAY_DATABASE_URL", validWatcherDatabaseURL)
			t.Setenv("W2CPAY_DISCOVERY_COLLECTOR_SLOT", "A")
			t.Setenv(testCase.key, testCase.value)

			_, err := Load(ComponentWatcher)
			if err == nil ||
				!strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("validation error = %v", err)
			}
		})
	}
}
