package redis

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
)

func TestNewBuildsLazyClientFromValidatedConfiguration(t *testing.T) {
	client := New(config.RedisConfig{
		Address:      "redis.internal:6380",
		Username:     "worker",
		Password:     "test-password",
		Database:     3,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 4 * time.Second,
		UseTLS:       true,
	})
	t.Cleanup(func() { _ = client.Close() })

	options := client.Options()
	if options.Addr != "redis.internal:6380" ||
		options.Username != "worker" ||
		options.Password != "test-password" ||
		options.DB != 3 ||
		options.DialTimeout != 2*time.Second ||
		options.ReadTimeout != 3*time.Second ||
		options.WriteTimeout != 4*time.Second {
		t.Fatalf("unexpected Redis options: %+v", options)
	}
	if options.TLSConfig == nil ||
		options.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("unexpected Redis TLS configuration: %+v", options.TLSConfig)
	}
}
