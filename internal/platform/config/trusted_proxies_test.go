package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestProductionTrustedProxiesAreParsedNormalizedAndDeduplicated(t *testing.T) {
	setAPIInfrastructure(t, "production")
	setRequiredAPISecrets(t)
	t.Setenv("W2CPAY_TRUSTED_PROXIES", "172.30.0.3/29, 127.0.0.1,172.30.0.0/29")

	cfg, err := Load(ComponentAPI)
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{"172.30.0.0/29", "127.0.0.1"}
	if !reflect.DeepEqual(cfg.HTTP.TrustedProxies, expected) {
		t.Fatalf("trusted proxies = %#v, want %#v", cfg.HTTP.TrustedProxies, expected)
	}
}

func TestProductionAndStagingRequireTrustedProxy(t *testing.T) {
	for _, environment := range []string{"production", "staging"} {
		t.Run(environment, func(t *testing.T) {
			setAPIInfrastructure(t, environment)
			setRequiredAPISecrets(t)
			t.Setenv("W2CPAY_TRUSTED_PROXIES", "none")

			_, err := Load(ComponentAPI)
			if err == nil || !strings.Contains(err.Error(), "required") {
				t.Fatalf("missing trusted proxy error = %v", err)
			}
		})
	}
}

func TestTrustedProxyRejectsUniversalOrInvalidEntries(t *testing.T) {
	for _, value := range []string{
		"0.0.0.0/0",
		"::/0",
		"0.0.0.0",
		"::",
		"proxy.internal",
		"172.30.0.0/29,none",
		"172.30.0.0/29,",
	} {
		t.Run(value, func(t *testing.T) {
			setAPIInfrastructure(t, "test")
			setRequiredAPISecrets(t)
			t.Setenv("W2CPAY_TRUSTED_PROXIES", value)

			if _, err := Load(ComponentAPI); err == nil {
				t.Fatalf("trusted proxy %q was accepted", value)
			}
		})
	}
}

func TestDevelopmentCanExplicitlyDisableTrustedProxies(t *testing.T) {
	setAPIInfrastructure(t, "development")
	setRequiredAPISecrets(t)
	t.Setenv("W2CPAY_TRUSTED_PROXIES", "none")

	cfg, err := Load(ComponentAPI)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTP.TrustedProxies != nil {
		t.Fatalf("trusted proxies should be disabled: %#v", cfg.HTTP.TrustedProxies)
	}
}
