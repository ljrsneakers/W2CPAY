package config

import (
	"strings"
	"testing"
	"time"
)

const validDiscoveryPromoterDatabaseURL = "postgres://w2cpay_discovery_promoter_login:secret@postgres:5432/w2cpay"

func TestLoadDiscoveryPromoterDefaults(t *testing.T) {
	t.Setenv("W2CPAY_DATABASE_URL", validDiscoveryPromoterDatabaseURL)
	cfg, err := Load(ComponentDiscoveryPromoter)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.ApplicationName != "w2cpay/discovery-promoter" {
		t.Fatalf("application name=%q", cfg.Database.ApplicationName)
	}
	if cfg.DiscoveryPromoter.PollInterval != 5*time.Second || cfg.DiscoveryPromoter.RunTimeout != 4*time.Second || cfg.DiscoveryPromoter.Lease != 15*time.Second {
		t.Fatalf("defaults=%+v", cfg.DiscoveryPromoter)
	}
	if cfg.Redis.Address != "" || len(cfg.Secrets.ConfigEncryptionKey) != 0 {
		t.Fatal("promoter loaded forbidden dependencies")
	}
}

func TestProductionDiscoveryPromoterRequiresDedicatedLogin(t *testing.T) {
	for _, tc := range []struct {
		login string
		ok    bool
	}{{"w2cpay_discovery_promoter_login", true}, {"w2cpay_discovery_aggregator_login", false}, {"w2cpay_worker_login", false}, {"w2cpay_discovery_promoter", false}} {
		t.Run(tc.login, func(t *testing.T) {
			t.Setenv("W2CPAY_ENVIRONMENT", "production")
			t.Setenv("W2CPAY_DATABASE_URL", "postgres://"+tc.login+":secret@postgres:5432/w2cpay")
			_, err := Load(ComponentDiscoveryPromoter)
			if tc.ok && err != nil {
				t.Fatal(err)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), "w2cpay_discovery_promoter_login")) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestDiscoveryPromoterRejectsFractionalLease(t *testing.T) {
	t.Setenv("W2CPAY_DATABASE_URL", validDiscoveryPromoterDatabaseURL)
	t.Setenv("W2CPAY_DISCOVERY_PROMOTER_LEASE", "5500ms")
	if _, err := Load(ComponentDiscoveryPromoter); err == nil {
		t.Fatal("fractional database lease accepted")
	}
}
