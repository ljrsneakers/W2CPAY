package config

import (
	"os"
	"testing"
)

const (
	validJWTSigningKeyHex       = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	validConfigEncryptionKeyHex = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
	validAuthRateLimitKeyHex    = "102132435465768798a9bacbdcedfe0f102132435465768798a9bacbdcedfe0f"
	validAPIKeyKEKHex           = "31425364758697a8b9cadbecfd0e1f2031425364758697a8b9cadbecfd0e1f20"
)

func setRequiredAPISecrets(t *testing.T) {
	t.Helper()
	unsetEnv(
		t,
		"W2CPAY_JWT_SIGNING_KEY_FILE",
		"W2CPAY_CONFIG_ENCRYPTION_KEY_FILE",
		"W2CPAY_AUTH_RATE_LIMIT_KEY_FILE",
		"W2CPAY_AUTH_DATABASE_URL_FILE",
		"W2CPAY_DATABASE_READONLY_URL_FILE",
		"W2CPAY_API_KEY_KEK_KEYRING",
	)
	t.Setenv("W2CPAY_JWT_SIGNING_KEY", validJWTSigningKeyHex)
	t.Setenv("W2CPAY_CONFIG_ENCRYPTION_KEY", validConfigEncryptionKeyHex)
	t.Setenv("W2CPAY_AUTH_RATE_LIMIT_KEY", validAuthRateLimitKeyHex)
	keyringPath := t.TempDir() + string(os.PathSeparator) + "api-key-keks"
	if err := os.WriteFile(
		keyringPath,
		[]byte("1="+validAPIKeyKEKHex+"\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	t.Setenv("W2CPAY_API_KEY_KEK_KEYRING_FILE", keyringPath)
	t.Setenv("W2CPAY_API_KEY_KEK_ACTIVE_VERSION", "1")
	t.Setenv("W2CPAY_ADMIN_ALLOWED_ORIGINS", "https://admin.example.test")
	t.Setenv(
		"W2CPAY_AUTH_DATABASE_URL",
		"postgres://w2cpay_auth_login:secret@postgres:5432/w2cpay",
	)
	t.Setenv(
		"W2CPAY_DATABASE_READONLY_URL",
		"postgres://w2cpay_readonly_login:secret@postgres:5432/w2cpay",
	)
	t.Setenv("W2CPAY_TRUSTED_PROXIES", "none")
	t.Setenv("W2CPAY_CHECKOUT_BASE_URL", "https://pay.example.test")
}

func setRequiredWorkerSecrets(t *testing.T) {
	t.Helper()
	unsetEnv(t, "W2CPAY_CONFIG_ENCRYPTION_KEY_FILE")
	t.Setenv("W2CPAY_CONFIG_ENCRYPTION_KEY", validConfigEncryptionKeyHex)
}

func unsetEnv(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		value, exists := os.LookupEnv(name)
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if exists {
				_ = os.Setenv(name, value)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}
}
