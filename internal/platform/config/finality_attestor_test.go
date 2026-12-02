package config

import (
	"strings"
	"testing"
	"time"
)

const validFinalityDatabaseURL = "postgres://w2cpay_finality_trongrid_login:secret@postgres:5432/w2cpay"

func TestLoadFinalityAttestorDefaults(t *testing.T) {
	t.Setenv("W2CPAY_DATABASE_URL", validFinalityDatabaseURL)

	cfg, err := Load(ComponentFinalityAttestor)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Component != ComponentFinalityAttestor {
		t.Fatalf("component = %q", cfg.Component)
	}
	if cfg.Database.ApplicationName != "w2cpay/finality-attestor" {
		t.Fatalf(
			"database application name = %q",
			cfg.Database.ApplicationName,
		)
	}
	if cfg.FinalityAttestor.PollInterval != 10*time.Second ||
		cfg.FinalityAttestor.RunTimeout != 8*time.Second ||
		cfg.FinalityAttestor.BatchSize != 32 ||
		cfg.FinalityAttestor.MaxConcurrency != 4 {
		t.Fatalf(
			"unexpected finality attestor defaults: %+v",
			cfg.FinalityAttestor,
		)
	}
}

func TestFinalityAttestorDoesNotRequireRedisOrEncryptionKeys(
	t *testing.T,
) {
	t.Setenv("W2CPAY_DATABASE_URL", validFinalityDatabaseURL)
	t.Setenv("W2CPAY_REDIS_ADDR", "not-a-valid-redis-address")
	t.Setenv("W2CPAY_REDIS_TLS", "not-a-boolean")
	t.Setenv("W2CPAY_CONFIG_ENCRYPTION_KEY", "not-a-key")

	cfg, err := Load(ComponentFinalityAttestor)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Redis.Address != "" ||
		len(cfg.Secrets.ConfigEncryptionKey) != 0 {
		t.Fatalf(
			"unexpected finality dependencies: redis=%q encryption=%d",
			cfg.Redis.Address,
			len(cfg.Secrets.ConfigEncryptionKey),
		)
	}
}

func TestStagingAndProductionFinalityAttestorRequireScopedPrincipal(
	t *testing.T,
) {
	tests := []struct {
		name        string
		environment string
		databaseURL string
		wantError   bool
	}{
		{
			name:        "production scoped identity",
			environment: "production",
			databaseURL: validFinalityDatabaseURL,
		},
		{
			name:        "staging scoped identity",
			environment: "staging",
			databaseURL: "postgres://w2cpay_finality_operator_b_login:secret@postgres:5432/w2cpay",
		},
		{
			name:        "capability role is not a login identity",
			environment: "production",
			databaseURL: "postgres://w2cpay_finality_attestor:secret@postgres:5432/w2cpay",
			wantError:   true,
		},
		{
			name:        "generic runtime identity",
			environment: "staging",
			databaseURL: "postgres://w2cpay_worker_login:secret@postgres:5432/w2cpay",
			wantError:   true,
		},
		{
			name:        "uppercase provider identity",
			environment: "production",
			databaseURL: "postgres://w2cpay_finality_TRONGRID_login:secret@postgres:5432/w2cpay",
			wantError:   true,
		},
		{
			name:        "hyphenated provider identity",
			environment: "production",
			databaseURL: "postgres://w2cpay_finality_operator-a_login:secret@postgres:5432/w2cpay",
			wantError:   true,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Setenv("W2CPAY_ENVIRONMENT", testCase.environment)
			t.Setenv("W2CPAY_DATABASE_URL", testCase.databaseURL)

			_, err := Load(ComponentFinalityAttestor)
			if testCase.wantError {
				if err == nil ||
					!strings.Contains(
						err.Error(),
						"w2cpay_finality_<provider>_login",
					) {
					t.Fatalf("database boundary error = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
		})
	}
}

func TestFinalityAttestorRejectsPGXAuthorityOverrides(t *testing.T) {
	overrides := []string{
		"user=postgres",
		"%75ser=postgres",
		"host=attacker.example",
		"hostaddr=203.0.113.10",
		"port=6432",
		"dbname=postgres",
		"database=postgres",
		"password=attacker-secret",
		"service=privileged",
		"servicefile=%2Ftmp%2Fpg_service.conf",
		"passfile=%2Ftmp%2Fpgpass",
		"options=-c%20role%3Dpostgres",
		"role=postgres",
		"session_authorization=postgres",
		"search_path=attacker",
		"replication=database",
	}
	for _, query := range overrides {
		t.Run(query, func(t *testing.T) {
			t.Setenv("W2CPAY_ENVIRONMENT", "production")
			t.Setenv(
				"W2CPAY_DATABASE_URL",
				validFinalityDatabaseURL+"?"+query,
			)

			_, err := Load(ComponentFinalityAttestor)
			if err == nil ||
				!strings.Contains(
					err.Error(),
					"must not override connection identity or target",
				) {
				t.Fatalf("override validation error = %v", err)
			}
			if strings.Contains(err.Error(), "attacker-secret") {
				t.Fatalf("validation exposed a DSN secret: %v", err)
			}
		})
	}
}

func TestFinalityAttestorAllowsNonIdentityPGXOptions(t *testing.T) {
	t.Setenv("W2CPAY_ENVIRONMENT", "production")
	t.Setenv(
		"W2CPAY_DATABASE_URL",
		validFinalityDatabaseURL+
			"?sslmode=require&connect_timeout=3&application_name=ignored",
	)

	if _, err := Load(ComponentFinalityAttestor); err != nil {
		t.Fatalf("safe PGX options rejected: %v", err)
	}
}

func TestFinalityAttestorRejectsUnsafeRuntimeLimits(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
		want  string
	}{
		{
			name:  "poll too short",
			key:   "W2CPAY_FINALITY_ATTESTOR_POLL_INTERVAL",
			value: "999ms",
			want:  "POLL_INTERVAL",
		},
		{
			name:  "poll too long",
			key:   "W2CPAY_FINALITY_ATTESTOR_POLL_INTERVAL",
			value: "61s",
			want:  "POLL_INTERVAL",
		},
		{
			name:  "run too short for bounded lease",
			key:   "W2CPAY_FINALITY_ATTESTOR_RUN_TIMEOUT",
			value: "999ms",
			want:  "RUN_TIMEOUT",
		},
		{
			name:  "run too long",
			key:   "W2CPAY_FINALITY_ATTESTOR_RUN_TIMEOUT",
			value: "31s",
			want:  "RUN_TIMEOUT",
		},
		{
			name:  "run exceeds poll",
			key:   "W2CPAY_FINALITY_ATTESTOR_RUN_TIMEOUT",
			value: "11s",
			want:  "must not exceed",
		},
		{
			name:  "run reaches shutdown deadline",
			key:   "W2CPAY_FINALITY_ATTESTOR_RUN_TIMEOUT",
			value: "20s",
			want:  "must be shorter",
		},
		{
			name:  "empty batch",
			key:   "W2CPAY_FINALITY_ATTESTOR_BATCH_SIZE",
			value: "0",
			want:  "BATCH_SIZE",
		},
		{
			name:  "oversized batch",
			key:   "W2CPAY_FINALITY_ATTESTOR_BATCH_SIZE",
			value: "101",
			want:  "BATCH_SIZE",
		},
		{
			name:  "zero concurrency",
			key:   "W2CPAY_FINALITY_ATTESTOR_MAX_CONCURRENCY",
			value: "0",
			want:  "MAX_CONCURRENCY",
		},
		{
			name:  "oversized concurrency",
			key:   "W2CPAY_FINALITY_ATTESTOR_MAX_CONCURRENCY",
			value: "17",
			want:  "MAX_CONCURRENCY",
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Setenv("W2CPAY_DATABASE_URL", validFinalityDatabaseURL)
			t.Setenv(testCase.key, testCase.value)

			_, err := Load(ComponentFinalityAttestor)
			if err == nil ||
				!strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("validation error = %v", err)
			}
		})
	}
}

func TestFinalityAttestorRejectsConcurrencyAboveBatch(t *testing.T) {
	t.Setenv("W2CPAY_DATABASE_URL", validFinalityDatabaseURL)
	t.Setenv("W2CPAY_FINALITY_ATTESTOR_BATCH_SIZE", "3")
	t.Setenv("W2CPAY_FINALITY_ATTESTOR_MAX_CONCURRENCY", "4")

	_, err := Load(ComponentFinalityAttestor)
	if err == nil || !strings.Contains(err.Error(), "batch size") {
		t.Fatalf("validation error = %v", err)
	}
}

func TestFinalityAttestorRequiresRunTimeoutBelowShutdown(t *testing.T) {
	t.Setenv("W2CPAY_DATABASE_URL", validFinalityDatabaseURL)
	t.Setenv("W2CPAY_SHUTDOWN_TIMEOUT", "10s")
	t.Setenv("W2CPAY_FINALITY_ATTESTOR_POLL_INTERVAL", "10s")
	t.Setenv("W2CPAY_FINALITY_ATTESTOR_RUN_TIMEOUT", "10s")

	_, err := Load(ComponentFinalityAttestor)
	if err == nil || !strings.Contains(err.Error(), "must be shorter") {
		t.Fatalf("validation error = %v", err)
	}
}

func TestFinalityAttestorUsesSchedulerHeartbeatContract(t *testing.T) {
	t.Setenv("W2CPAY_DATABASE_URL", validFinalityDatabaseURL)
	t.Setenv("W2CPAY_HEARTBEAT_INTERVAL", "31s")

	_, err := Load(ComponentFinalityAttestor)
	if err == nil ||
		!strings.Contains(err.Error(), "runtime schedulers") {
		t.Fatalf("heartbeat validation error = %v", err)
	}
}
