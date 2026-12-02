package config

import (
	"strings"
	"testing"
	"time"
)

func TestAdminAuthDevelopmentDefaults(t *testing.T) {
	setAPIInfrastructure(t, "development")
	setRequiredAPISecrets(t)
	unsetEnv(
		t,
		"W2CPAY_ADMIN_ALLOWED_ORIGINS",
		"W2CPAY_ADMIN_ACCESS_TTL",
		"W2CPAY_ADMIN_REFRESH_TTL",
		"W2CPAY_ADMIN_SESSION_TTL",
	)

	cfg, err := Load(ComponentAPI)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	defer cfg.WipeSecrets()

	if len(cfg.AdminAuth.AllowedOrigins) != 1 ||
		cfg.AdminAuth.AllowedOrigins[0] != "https://127.0.0.1" {
		t.Fatalf("allowed origins = %#v", cfg.AdminAuth.AllowedOrigins)
	}
	if cfg.AdminAuth.AccessTTL != DefaultAdminAccessTTL ||
		cfg.AdminAuth.RefreshTTL != DefaultAdminRefreshTTL ||
		cfg.AdminAuth.SessionTTL != DefaultAdminSessionTTL {
		t.Fatalf("unexpected administrator authentication TTL defaults")
	}
	if cfg.AdminAuth.Issuer != AdminAccessTokenIssuer ||
		cfg.AdminAuth.Audience != AdminAccessTokenAudience {
		t.Fatalf(
			"unexpected token trust domain %q / %q",
			cfg.AdminAuth.Issuer,
			cfg.AdminAuth.Audience,
		)
	}
}

func TestAdminAuthProductionAndStagingRequireAllowedOrigins(t *testing.T) {
	for _, environment := range []string{"production", "staging"} {
		t.Run(environment, func(t *testing.T) {
			setAPIInfrastructure(t, environment)
			setRequiredAPISecrets(t)
			unsetEnv(t, "W2CPAY_ADMIN_ALLOWED_ORIGINS")
			t.Setenv("W2CPAY_TRUSTED_PROXIES", "172.30.0.0/29")

			_, err := Load(ComponentAPI)
			if err == nil ||
				!strings.Contains(err.Error(), "W2CPAY_ADMIN_ALLOWED_ORIGINS") {
				t.Fatalf("missing allowed origins error = %v", err)
			}
		})
	}
}

func TestAdminAuthAllowedOriginsAreCanonicalAndDeduplicated(t *testing.T) {
	setAPIInfrastructure(t, "test")
	setRequiredAPISecrets(t)
	t.Setenv(
		"W2CPAY_ADMIN_ALLOWED_ORIGINS",
		"https://ADMIN.example.test:443, https://admin.example.test,https://[2001:db8::1]:8443",
	)

	cfg, err := Load(ComponentAPI)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	defer cfg.WipeSecrets()

	want := []string{
		"https://admin.example.test",
		"https://[2001:db8::1]:8443",
	}
	if len(cfg.AdminAuth.AllowedOrigins) != len(want) {
		t.Fatalf("allowed origins = %#v", cfg.AdminAuth.AllowedOrigins)
	}
	for index := range want {
		if cfg.AdminAuth.AllowedOrigins[index] != want[index] {
			t.Fatalf("allowed origins = %#v", cfg.AdminAuth.AllowedOrigins)
		}
	}
}

func TestAdminAuthRejectsUnsafeOrigins(t *testing.T) {
	testCases := []string{
		"",
		"*",
		"https://*.example.test",
		"http://admin.example.test",
		"https://user@admin.example.test",
		"https://admin.example.test/",
		"https://admin.example.test/path",
		"https://admin.example.test?query=1",
		"https://admin.example.test#fragment",
		"https://admin.example.test,",
		"https://admin..example.test",
	}

	for _, origin := range testCases {
		t.Run(strings.ReplaceAll(origin, "/", "_"), func(t *testing.T) {
			setAPIInfrastructure(t, "test")
			setRequiredAPISecrets(t)
			t.Setenv("W2CPAY_ADMIN_ALLOWED_ORIGINS", origin)

			_, err := Load(ComponentAPI)
			if err == nil ||
				!strings.Contains(err.Error(), "W2CPAY_ADMIN_ALLOWED_ORIGINS") {
				t.Fatalf("unsafe origin %q error = %v", origin, err)
			}
		})
	}
}

func TestAdminAuthTTLValidation(t *testing.T) {
	testCases := []struct {
		name    string
		access  string
		refresh string
		session string
		want    string
	}{
		{
			name:   "access exceeds limit",
			access: "15m1s",
			want:   "W2CPAY_ADMIN_ACCESS_TTL",
		},
		{
			name:   "access fractional seconds",
			access: "1.5s",
			want:   "W2CPAY_ADMIN_ACCESS_TTL",
		},
		{
			name:    "refresh below handler minimum",
			refresh: "4m59s",
			want:    "W2CPAY_ADMIN_REFRESH_TTL",
		},
		{
			name:    "refresh fractional seconds",
			refresh: "5m0.5s",
			want:    "W2CPAY_ADMIN_REFRESH_TTL",
		},
		{
			name:    "session exceeds limit",
			session: "745h",
			want:    "W2CPAY_ADMIN_SESSION_TTL",
		},
		{
			name:    "refresh exceeds session",
			refresh: "25h",
			session: "24h",
			want:    "must not exceed",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			setAPIInfrastructure(t, "test")
			setRequiredAPISecrets(t)
			if testCase.access != "" {
				t.Setenv("W2CPAY_ADMIN_ACCESS_TTL", testCase.access)
			}
			if testCase.refresh != "" {
				t.Setenv("W2CPAY_ADMIN_REFRESH_TTL", testCase.refresh)
			}
			if testCase.session != "" {
				t.Setenv("W2CPAY_ADMIN_SESSION_TTL", testCase.session)
			}

			_, err := Load(ComponentAPI)
			if err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("TTL validation error = %v", err)
			}
		})
	}
}

func TestAdminAuthAcceptsReviewedTTLRelationship(t *testing.T) {
	setAPIInfrastructure(t, "test")
	setRequiredAPISecrets(t)
	t.Setenv("W2CPAY_ADMIN_ACCESS_TTL", "12m")
	t.Setenv("W2CPAY_ADMIN_REFRESH_TTL", "24h")
	t.Setenv("W2CPAY_ADMIN_SESSION_TTL", "24h")

	cfg, err := Load(ComponentAPI)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	defer cfg.WipeSecrets()
	if cfg.AdminAuth.AccessTTL != 12*time.Minute ||
		cfg.AdminAuth.RefreshTTL != 24*time.Hour ||
		cfg.AdminAuth.SessionTTL != 24*time.Hour {
		t.Fatalf("unexpected TTL configuration: %#v", cfg.AdminAuth)
	}
}

func TestAdminAuthAcceptsDatabaseSessionBoundary(t *testing.T) {
	setAPIInfrastructure(t, "test")
	setRequiredAPISecrets(t)
	t.Setenv("W2CPAY_ADMIN_REFRESH_TTL", "720h")
	t.Setenv("W2CPAY_ADMIN_SESSION_TTL", "744h")

	cfg, err := Load(ComponentAPI)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	defer cfg.WipeSecrets()
	if cfg.AdminAuth.RefreshTTL != 30*24*time.Hour ||
		cfg.AdminAuth.SessionTTL != MaxAdminSessionTTL {
		t.Fatalf("unexpected boundary TTL configuration: %#v", cfg.AdminAuth)
	}
}
