package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadReadsSecretFiles(t *testing.T) {
	t.Setenv("W2CPAY_ENVIRONMENT", "test")
	t.Setenv("W2CPAY_DATABASE_URL_FILE", writeSecret(t, "postgres://app:secret@postgres:5432/w2cpay\n"))
	t.Setenv("W2CPAY_AUTH_DATABASE_URL_FILE", writeSecret(t, "postgres://auth:secret@postgres:5432/w2cpay\n"))
	t.Setenv("W2CPAY_DATABASE_READONLY_URL_FILE", writeSecret(t, "postgres://w2cpay_readonly_login:secret@postgres:5432/w2cpay\n"))
	t.Setenv("W2CPAY_REDIS_ADDR_FILE", writeSecret(t, "redis:6379\n"))
	t.Setenv("W2CPAY_REDIS_PASSWORD_FILE", writeSecret(t, "redis-secret\n"))
	t.Setenv("W2CPAY_JWT_SIGNING_KEY_FILE", writeSecret(t, validJWTSigningKeyHex+"\n"))
	t.Setenv("W2CPAY_CONFIG_ENCRYPTION_KEY_FILE", writeSecret(t, validConfigEncryptionKeyHex+"\n"))
	t.Setenv("W2CPAY_AUTH_RATE_LIMIT_KEY_FILE", writeSecret(t, validAuthRateLimitKeyHex+"\n"))
	t.Setenv(
		"W2CPAY_API_KEY_KEK_KEYRING_FILE",
		writeSecret(t, "1="+validAPIKeyKEKHex+"\n"),
	)
	t.Setenv("W2CPAY_API_KEY_KEK_ACTIVE_VERSION", "1")
	t.Setenv("W2CPAY_MFA_SECRET_KEY_VERSION", "1")
	t.Setenv("W2CPAY_TRUSTED_PROXIES", "none")
	t.Setenv("W2CPAY_ADMIN_ALLOWED_ORIGINS", "https://admin.example.test")

	cfg, err := Load(ComponentAPI)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Database.URL != "postgres://app:secret@postgres:5432/w2cpay" {
		t.Fatalf("unexpected database URL")
	}
	if cfg.AuthDatabase.URL != "postgres://auth:secret@postgres:5432/w2cpay" {
		t.Fatalf("unexpected auth database URL")
	}
	if cfg.Database.ApplicationName != "w2cpay/api" ||
		cfg.AuthDatabase.ApplicationName != "w2cpay/api-auth" {
		t.Fatalf(
			"unexpected database application names: %q %q",
			cfg.Database.ApplicationName,
			cfg.AuthDatabase.ApplicationName,
		)
	}
	if cfg.Redis.Password != "redis-secret" {
		t.Fatalf("unexpected redis password")
	}
	if len(cfg.Secrets.JWTSigningKey) != 64 {
		t.Fatalf("JWT signing key bytes = %d", len(cfg.Secrets.JWTSigningKey))
	}
	if len(cfg.Secrets.ConfigEncryptionKey) != 32 {
		t.Fatalf("config encryption key bytes = %d", len(cfg.Secrets.ConfigEncryptionKey))
	}
	if len(cfg.Secrets.AuthRateLimitKey) != 32 {
		t.Fatalf(
			"authentication rate-limit key bytes = %d",
			len(cfg.Secrets.AuthRateLimitKey),
		)
	}
	if cfg.MFA.ActiveSecretKeyVersion != CurrentMFASecretKeyVersion {
		t.Fatalf(
			"MFA active secret key version = %d",
			cfg.MFA.ActiveSecretKeyVersion,
		)
	}
	if cfg.APIKeySecrets.ActiveKEKVersion != 1 ||
		len(cfg.Secrets.APIKeyKEKs) != 1 ||
		len(cfg.Secrets.APIKeyKEKs[1]) != apiKeyKEKSize {
		t.Fatalf(
			"unexpected API Key KEK configuration: active=%d versions=%d",
			cfg.APIKeySecrets.ActiveKEKVersion,
			len(cfg.Secrets.APIKeyKEKs),
		)
	}
}

func TestLoadCheckoutEnabledGate(t *testing.T) {
	loadAPI := func(t *testing.T) Config {
		t.Helper()
		setRequiredAPISecrets(t)
		t.Setenv("W2CPAY_ENVIRONMENT", "test")
		t.Setenv(
			"W2CPAY_DATABASE_URL",
			"postgres://app:secret@postgres:5432/w2cpay",
		)
		t.Setenv("W2CPAY_REDIS_ADDR", "redis:6379")
		cfg, err := Load(ComponentAPI)
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		return cfg
	}

	t.Run("defaults off when unset", func(t *testing.T) {
		unsetEnv(t, "W2CPAY_CHECKOUT_ENABLED")
		if loadAPI(t).CheckoutEnabled {
			t.Fatal("CheckoutEnabled must default to false")
		}
	})

	t.Run("enabled when explicitly true", func(t *testing.T) {
		t.Setenv("W2CPAY_CHECKOUT_ENABLED", "true")
		if !loadAPI(t).CheckoutEnabled {
			t.Fatal(
				"CheckoutEnabled must be true when W2CPAY_CHECKOUT_ENABLED=true",
			)
		}
	})

	t.Run("fails closed on unparseable value", func(t *testing.T) {
		t.Setenv("W2CPAY_CHECKOUT_ENABLED", "not-a-bool")
		if loadAPI(t).CheckoutEnabled {
			t.Fatal(
				"CheckoutEnabled must fail closed to false on an unparseable value",
			)
		}
	})
}

func TestLoadFundingMutationGates(t *testing.T) {
	loadAPI := func(t *testing.T) Config {
		t.Helper()
		setRequiredAPISecrets(t)
		t.Setenv("W2CPAY_ENVIRONMENT", "test")
		t.Setenv(
			"W2CPAY_DATABASE_URL",
			"postgres://app:secret@postgres:5432/w2cpay",
		)
		t.Setenv("W2CPAY_REDIS_ADDR", "redis:6379")
		cfg, err := Load(ComponentAPI)
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		return cfg
	}

	gates := map[string]struct {
		env string
		get func(Config) bool
	}{
		"invoice cancel": {
			env: "W2CPAY_INVOICE_CANCEL_ENABLED",
			get: func(c Config) bool { return c.InvoiceCancelEnabled },
		},
		"manual review resolution": {
			env: "W2CPAY_MANUAL_REVIEW_RESOLUTION_ENABLED",
			get: func(c Config) bool { return c.ManualReviewResolutionEnabled },
		},
	}
	for name, gate := range gates {
		t.Run(name+" defaults off when unset", func(t *testing.T) {
			unsetEnv(t, gate.env)
			if gate.get(loadAPI(t)) {
				t.Fatalf("%s must default to false", gate.env)
			}
		})
		t.Run(name+" enabled when explicitly true", func(t *testing.T) {
			t.Setenv(gate.env, "true")
			if !gate.get(loadAPI(t)) {
				t.Fatalf("%s=true must enable the gate", gate.env)
			}
		})
		t.Run(name+" fails closed on unparseable value", func(t *testing.T) {
			t.Setenv(gate.env, "not-a-bool")
			if gate.get(loadAPI(t)) {
				t.Fatalf("%s must fail closed to false on an unparseable value", gate.env)
			}
		})
	}
}

func TestLoadRejectsDirectAndFileValue(t *testing.T) {
	t.Setenv("W2CPAY_DATABASE_URL", "postgres://app:secret@postgres:5432/w2cpay")
	t.Setenv("W2CPAY_DATABASE_URL_FILE", writeSecret(t, "postgres://other@postgres:5432/w2cpay"))

	_, err := Load(ComponentMigrate)
	if err == nil || !strings.Contains(err.Error(), "cannot both be set") {
		t.Fatalf("expected conflict error, got %v", err)
	}
}

func TestLoadRejectsMalformedValues(t *testing.T) {
	setRequiredAPISecrets(t)
	t.Setenv("W2CPAY_DATABASE_URL", "mysql://db/w2cpay")
	t.Setenv("W2CPAY_REDIS_ADDR", "missing-port")
	t.Setenv("W2CPAY_HTTP_READ_TIMEOUT", "not-a-duration")

	_, err := Load(ComponentAPI)
	if err == nil {
		t.Fatal("expected validation error")
	}
	for _, fragment := range []string{"postgres", "host:port", "READ_TIMEOUT"} {
		if !strings.Contains(err.Error(), fragment) {
			t.Errorf("error %q does not contain %q", err, fragment)
		}
	}
}

func TestMigrationDoesNotRequireRedis(t *testing.T) {
	t.Setenv("W2CPAY_DATABASE_URL", "postgres://migrator:secret@postgres:5432/w2cpay")
	t.Setenv("W2CPAY_REDIS_ADDR", "")

	if _, err := Load(ComponentMigrate); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestProductionRequiresDedicatedAPIDatabasePrincipals(t *testing.T) {
	testCases := []struct {
		name        string
		apiURL      string
		authURL     string
		readonlyURL string
		want        string
	}{
		{
			name:    "shared principal",
			apiURL:  "postgres://w2cpay_api_login:secret@postgres:5432/w2cpay",
			authURL: "postgres://w2cpay_api_login:secret@postgres:5432/w2cpay",
			want:    "w2cpay_auth_login",
		},
		{
			name:    "owner principal",
			apiURL:  "postgres://postgres:secret@postgres:5432/w2cpay",
			authURL: "postgres://w2cpay_auth_login:secret@postgres:5432/w2cpay",
			want:    "w2cpay_api_login",
		},
		{
			name:    "different database",
			apiURL:  "postgres://w2cpay_api_login:secret@postgres:5432/w2cpay",
			authURL: "postgres://w2cpay_auth_login:secret@postgres:5432/other",
			want:    "same PostgreSQL database",
		},
		{
			name:        "readonly principal",
			apiURL:      "postgres://w2cpay_api_login:secret@postgres:5432/w2cpay",
			authURL:     "postgres://w2cpay_auth_login:secret@postgres:5432/w2cpay",
			readonlyURL: "postgres://w2cpay_api_login:secret@postgres:5432/w2cpay",
			want:        "w2cpay_readonly_login",
		},
		{
			name:        "readonly different database",
			apiURL:      "postgres://w2cpay_api_login:secret@postgres:5432/w2cpay",
			authURL:     "postgres://w2cpay_auth_login:secret@postgres:5432/w2cpay",
			readonlyURL: "postgres://w2cpay_readonly_login:secret@postgres:5432/other",
			want:        "same PostgreSQL database",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			setAPIInfrastructure(t, "production")
			setRequiredAPISecrets(t)
			t.Setenv("W2CPAY_DATABASE_URL", testCase.apiURL)
			t.Setenv("W2CPAY_AUTH_DATABASE_URL", testCase.authURL)
			if testCase.readonlyURL != "" {
				t.Setenv("W2CPAY_DATABASE_READONLY_URL", testCase.readonlyURL)
			}
			t.Setenv("W2CPAY_TRUSTED_PROXIES", "172.30.0.0/29")

			_, err := Load(ComponentAPI)
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("database boundary error = %v", err)
			}
		})
	}
}

func writeSecret(t *testing.T, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
