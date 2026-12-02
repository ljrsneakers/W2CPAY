package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func privateAPIKeyFile(t *testing.T, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "provider-api-key")
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDiscoveryProviderLoadsAPIKeyOnlyFromPrivateFile(t *testing.T) {
	path := privateAPIKeyFile(t, "secret-api-key-123")
	t.Setenv("W2CPAY_DISCOVERY_PROVIDER_AUTH_SCHEME", "API_KEY_HEADER")
	t.Setenv("W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF", "secret://discovery/trongrid-a-v1")
	t.Setenv("W2CPAY_DISCOVERY_PROVIDER_API_KEY_FILE", path)
	auth, err := loadDiscoveryProviderAuth("development")
	if err != nil {
		t.Fatal(err)
	}
	if auth.Scheme != "API_KEY_HEADER" || auth.CredentialRef != "secret://discovery/trongrid-a-v1" || string(auth.APIKey) != "secret-api-key-123" {
		t.Fatalf("unexpected auth metadata scheme=%q ref=%q keylen=%d", auth.Scheme, auth.CredentialRef, len(auth.APIKey))
	}
	wipeBytes(auth.APIKey)
}

func TestProductionDiscoveryProviderRequiresDedicatedSecretPath(t *testing.T) {
	path := privateAPIKeyFile(t, "secret-api-key-123")
	t.Setenv("W2CPAY_DISCOVERY_PROVIDER_AUTH_SCHEME", "API_KEY_HEADER")
	t.Setenv("W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF", "secret://discovery/trongrid-a-v1")
	t.Setenv("W2CPAY_DISCOVERY_PROVIDER_API_KEY_FILE", path)
	if _, err := loadDiscoveryProviderAuth("production"); err == nil || !strings.Contains(err.Error(), "dedicated runtime secret path") {
		t.Fatalf("error=%v", err)
	}
}

func TestProductionDiscoveryProviderRejectsNoneAndPlaintext(t *testing.T) {
	if _, err := loadDiscoveryProviderAuth("production"); err == nil {
		t.Fatal("production NONE accepted")
	}
	t.Setenv("W2CPAY_DISCOVERY_PROVIDER_AUTH_SCHEME", "API_KEY_HEADER")
	t.Setenv("W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF", "secret://discovery/trongrid-a-v1")
	t.Setenv("W2CPAY_DISCOVERY_PROVIDER_API_KEY", "secret-api-key-123")
	if _, err := loadDiscoveryProviderAuth("production"); err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("error=%v", err)
	}
}

func TestDiscoveryProviderRejectsUnsafeSecretFiles(t *testing.T) {
	for _, tc := range []struct{ name, value string }{{"newline", "secret-api-key-123\n"}, {"short", "short"}, {"space", " secret-api-key-123"}} {
		t.Run(tc.name, func(t *testing.T) {
			path := privateAPIKeyFile(t, tc.value)
			if _, err := readDiscoveryAPIKeyFile(path); err != nil {
				return
			}
			data, _ := os.ReadFile(path)
			if validateDiscoveryAPIKey(data) == nil {
				t.Fatal("unsafe key accepted")
			}
		})
	}
	t.Run("relative path", func(t *testing.T) {
		if _, err := readDiscoveryAPIKeyFile("provider-api-key"); err == nil {
			t.Fatal("relative secret path accepted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		target := privateAPIKeyFile(t, "secret-api-key-123")
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(target, link); err != nil {
			t.Skip(err)
		}
		if _, err := readDiscoveryAPIKeyFile(link); err == nil {
			t.Fatal("symlink accepted")
		}
	})
	t.Run("wide permissions", func(t *testing.T) {
		path := privateAPIKeyFile(t, "secret-api-key-123")
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readDiscoveryAPIKeyFile(path); err == nil {
			t.Fatal("wide permissions accepted")
		}
	})
}

func TestDevelopmentDiscoveryProviderAllowsNone(t *testing.T) {
	auth, err := loadDiscoveryProviderAuth("development")
	if err != nil || auth.Scheme != "NONE" {
		t.Fatalf("auth=%+v err=%v", auth, err)
	}
}

func TestConfigWipesDiscoveryProviderAPIKey(t *testing.T) {
	key := []byte("secret-api-key-123")
	cfg := Config{DiscoveryProviderAuth: DiscoveryProviderAuthConfig{Scheme: "API_KEY_HEADER", APIKey: key}}
	cfg.WipeSecrets()
	if cfg.DiscoveryProviderAuth.APIKey != nil {
		t.Fatal("API key reference retained")
	}
	for i, b := range key {
		if b != 0 {
			t.Fatalf("key byte %d not wiped", i)
		}
	}
}

func TestProviderAPIKeyProductionEntropyFloor(t *testing.T) {
	short := []byte("secret-api-key-123")
	if err := validateDiscoveryAPIKeyForEnvironment(short, "development"); err != nil {
		t.Fatalf("development key rejected: %v", err)
	}
	for _, environment := range []string{"staging", "production"} {
		if err := validateDiscoveryAPIKeyForEnvironment(short, environment); err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
			t.Fatalf("%s short key error=%v", environment, err)
		}
	}
	strong := []byte("0123456789abcdef0123456789abcdef")
	if err := validateDiscoveryAPIKeyForEnvironment(strong, "production"); err != nil {
		t.Fatalf("32-byte key rejected: %v", err)
	}
}
