package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestAPIRequiresJWTSigningKey(t *testing.T) {
	setAPIInfrastructure(t, "test")
	unsetEnv(t, "W2CPAY_JWT_SIGNING_KEY", "W2CPAY_JWT_SIGNING_KEY_FILE")
	t.Setenv("W2CPAY_CONFIG_ENCRYPTION_KEY", validConfigEncryptionKeyHex)

	_, err := Load(ComponentAPI)
	if err == nil || !strings.Contains(err.Error(), "W2CPAY_JWT_SIGNING_KEY") {
		t.Fatalf("missing JWT key error = %v", err)
	}
}

func TestAPIRequiresIndependentAuthRateLimitKey(t *testing.T) {
	setAPIInfrastructure(t, "test")
	unsetEnv(
		t,
		"W2CPAY_AUTH_RATE_LIMIT_KEY",
		"W2CPAY_AUTH_RATE_LIMIT_KEY_FILE",
	)
	t.Setenv("W2CPAY_JWT_SIGNING_KEY", validJWTSigningKeyHex)
	t.Setenv("W2CPAY_CONFIG_ENCRYPTION_KEY", validConfigEncryptionKeyHex)
	t.Setenv("W2CPAY_ADMIN_ALLOWED_ORIGINS", "https://admin.example.test")

	_, err := Load(ComponentAPI)
	if err == nil ||
		!strings.Contains(err.Error(), "W2CPAY_AUTH_RATE_LIMIT_KEY") {
		t.Fatalf("missing authentication rate-limit key error = %v", err)
	}
}

func TestAuthRateLimitKeyRejectsDirectAndFileConflict(t *testing.T) {
	setAPIInfrastructure(t, "test")
	setRequiredAPISecrets(t)
	t.Setenv(
		"W2CPAY_AUTH_RATE_LIMIT_KEY_FILE",
		writeSecret(t, validAuthRateLimitKeyHex),
	)

	_, err := Load(ComponentAPI)
	if err == nil || !strings.Contains(err.Error(), "cannot both be set") {
		t.Fatalf("authentication rate-limit key source conflict error = %v", err)
	}
}

func TestAuthRateLimitKeyRequiresExactly32Bytes(t *testing.T) {
	for _, key := range []string{
		strings.Repeat("r", 31),
		strings.Repeat("r", 33),
	} {
		t.Run(fmt.Sprintf("%d_bytes", len(key)), func(t *testing.T) {
			setAPIInfrastructure(t, "test")
			setRequiredAPISecrets(t)
			t.Setenv("W2CPAY_AUTH_RATE_LIMIT_KEY", key)

			_, err := Load(ComponentAPI)
			if err == nil ||
				!strings.Contains(err.Error(), "exactly 32 bytes") {
				t.Fatalf("authentication rate-limit key error = %v", err)
			}
		})
	}
}

func TestAuthRateLimitKeyCannotReuseOtherAPIKeys(t *testing.T) {
	testCases := []struct {
		name       string
		jwt        string
		encryption string
		rateLimit  string
	}{
		{
			name:       "JWT",
			jwt:        validAuthRateLimitKeyHex,
			encryption: validConfigEncryptionKeyHex,
			rateLimit:  validAuthRateLimitKeyHex,
		},
		{
			name:       "configuration encryption",
			jwt:        validJWTSigningKeyHex,
			encryption: validConfigEncryptionKeyHex,
			rateLimit:  validConfigEncryptionKeyHex,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			setAPIInfrastructure(t, "test")
			setRequiredAPISecrets(t)
			t.Setenv("W2CPAY_JWT_SIGNING_KEY", testCase.jwt)
			t.Setenv("W2CPAY_CONFIG_ENCRYPTION_KEY", testCase.encryption)
			t.Setenv("W2CPAY_AUTH_RATE_LIMIT_KEY", testCase.rateLimit)

			_, err := Load(ComponentAPI)
			if err == nil || !strings.Contains(err.Error(), "independent") {
				t.Fatalf("reused authentication rate-limit key error = %v", err)
			}
		})
	}
}

func TestCLIDoesNotRequireAuthRateLimitKey(t *testing.T) {
	unsetEnv(
		t,
		"W2CPAY_AUTH_RATE_LIMIT_KEY",
		"W2CPAY_AUTH_RATE_LIMIT_KEY_FILE",
		"W2CPAY_DATABASE_URL_FILE",
		"W2CPAY_CONFIG_ENCRYPTION_KEY_FILE",
	)
	t.Setenv(
		"W2CPAY_DATABASE_URL",
		"postgres://w2cpay_bootstrap_login:secret@postgres:5432/w2cpay",
	)
	t.Setenv("W2CPAY_CONFIG_ENCRYPTION_KEY", validConfigEncryptionKeyHex)

	cfg, err := Load(ComponentCLI)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	defer cfg.WipeSecrets()
	if cfg.Secrets.AuthRateLimitKey != nil {
		t.Fatal("CLI unexpectedly loaded the authentication rate-limit key")
	}
}

func TestRuntimeRequiresConfigEncryptionKey(t *testing.T) {
	setWorkerInfrastructure(t)
	unsetEnv(t, "W2CPAY_CONFIG_ENCRYPTION_KEY", "W2CPAY_CONFIG_ENCRYPTION_KEY_FILE")

	_, err := Load(ComponentWorker)
	if err == nil || !strings.Contains(err.Error(), "W2CPAY_CONFIG_ENCRYPTION_KEY") {
		t.Fatalf("missing encryption key error = %v", err)
	}
}

func TestCLIRequiresConfigEncryptionKey(t *testing.T) {
	t.Setenv(
		"W2CPAY_DATABASE_URL",
		"postgres://w2cpay_bootstrap_login:secret@postgres:5432/w2cpay",
	)
	unsetEnv(
		t,
		"W2CPAY_CONFIG_ENCRYPTION_KEY",
		"W2CPAY_CONFIG_ENCRYPTION_KEY_FILE",
	)

	_, err := Load(ComponentCLI)
	if err == nil ||
		!strings.Contains(err.Error(), "W2CPAY_CONFIG_ENCRYPTION_KEY") {
		t.Fatalf("missing CLI encryption key error = %v", err)
	}
}

func TestMFASecretKeyVersionValidation(t *testing.T) {
	for _, value := range []string{
		"0",
		"-1",
		"2",
		"7",
		"not-an-integer",
		"2147483648",
	} {
		t.Run(value, func(t *testing.T) {
			setAPIInfrastructure(t, "test")
			setRequiredAPISecrets(t)
			t.Setenv("W2CPAY_MFA_SECRET_KEY_VERSION", value)

			_, err := Load(ComponentAPI)
			if err == nil ||
				!strings.Contains(err.Error(), "W2CPAY_MFA_SECRET_KEY_VERSION") {
				t.Fatalf("key version %q error = %v", value, err)
			}
		})
	}
}

func TestSecretKeyRejectsDirectAndFileConflict(t *testing.T) {
	setAPIInfrastructure(t, "test")
	unsetEnv(t, "W2CPAY_JWT_SIGNING_KEY_FILE", "W2CPAY_CONFIG_ENCRYPTION_KEY_FILE")
	t.Setenv("W2CPAY_JWT_SIGNING_KEY", validJWTSigningKeyHex)
	t.Setenv("W2CPAY_JWT_SIGNING_KEY_FILE", writeSecret(t, validJWTSigningKeyHex))
	t.Setenv("W2CPAY_CONFIG_ENCRYPTION_KEY", validConfigEncryptionKeyHex)

	_, err := Load(ComponentAPI)
	if err == nil || !strings.Contains(err.Error(), "cannot both be set") {
		t.Fatalf("secret source conflict error = %v", err)
	}
}

func TestShortSecretDoesNotAppearInError(t *testing.T) {
	setAPIInfrastructure(t, "test")
	unsetEnv(t, "W2CPAY_JWT_SIGNING_KEY_FILE", "W2CPAY_CONFIG_ENCRYPTION_KEY_FILE")
	const shortSecret = "do-not-echo-me"
	t.Setenv("W2CPAY_JWT_SIGNING_KEY", shortSecret)
	t.Setenv("W2CPAY_CONFIG_ENCRYPTION_KEY", validConfigEncryptionKeyHex)

	_, err := Load(ComponentAPI)
	if err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("short key error = %v", err)
	}
	if strings.Contains(err.Error(), shortSecret) {
		t.Fatalf("secret leaked in error: %v", err)
	}
}

func TestRawAndHexSecretCarriers(t *testing.T) {
	raw := strings.Repeat("z", 32)
	decodedRaw, err := secretKeyOrFileWithDirectEnv(t, "W2CPAY_TEST_RAW_KEY", raw)
	if err != nil {
		t.Fatal(err)
	}
	if string(decodedRaw) != raw {
		t.Fatal("raw key carrier changed")
	}

	decodedHex, err := secretKeyOrFileWithDirectEnv(t, "W2CPAY_TEST_HEX_KEY", validConfigEncryptionKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(decodedHex) != 32 {
		t.Fatalf("decoded hex key length = %d", len(decodedHex))
	}

	if key, zeroErr := secretKeyOrFileWithDirectEnv(
		t,
		"W2CPAY_TEST_ZERO_KEY",
		strings.Repeat("0", 64),
	); zeroErr == nil || key != nil {
		t.Fatalf("all-zero key = %x, %v; want rejection", key, zeroErr)
	}
}

func secretKeyOrFileWithDirectEnv(t *testing.T, name, value string) ([]byte, error) {
	t.Helper()
	unsetEnv(t, name+"_FILE")
	t.Setenv(name, value)
	return secretKeyOrFile(name, 32)
}

func setAPIInfrastructure(t *testing.T, environment string) {
	t.Helper()
	unsetEnv(
		t,
		"W2CPAY_DATABASE_URL_FILE",
		"W2CPAY_AUTH_DATABASE_URL_FILE",
		"W2CPAY_DATABASE_READONLY_URL_FILE",
	)
	t.Setenv("W2CPAY_ENVIRONMENT", environment)
	t.Setenv(
		"W2CPAY_DATABASE_URL",
		"postgres://w2cpay_api_login:secret@postgres:5432/w2cpay",
	)
	t.Setenv(
		"W2CPAY_AUTH_DATABASE_URL",
		"postgres://w2cpay_auth_login:secret@postgres:5432/w2cpay",
	)
	t.Setenv(
		"W2CPAY_DATABASE_READONLY_URL",
		"postgres://w2cpay_readonly_login:secret@postgres:5432/w2cpay",
	)
	t.Setenv("W2CPAY_REDIS_ADDR", "redis:6379")
	if environment == "production" || environment == "staging" {
		t.Setenv("W2CPAY_TRUSTED_PROXIES", "172.30.0.0/29")
	} else {
		t.Setenv("W2CPAY_TRUSTED_PROXIES", "none")
	}
}

func setWorkerInfrastructure(t *testing.T) {
	t.Helper()
	t.Setenv("W2CPAY_ENVIRONMENT", "test")
	t.Setenv("W2CPAY_DATABASE_URL", "postgres://worker:secret@postgres:5432/w2cpay")
	t.Setenv("W2CPAY_REDIS_ADDR", "redis:6379")
}
