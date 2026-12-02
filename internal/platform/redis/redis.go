// Package redis owns Redis connection lifecycle.
package redis

import (
	"context"
	"crypto/tls"
	"fmt"

	goredis "github.com/redis/go-redis/v9"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
)

// New constructs a reconnecting Redis client without performing network I/O.
// Long-running processes whose PostgreSQL-only duties must survive a Redis
// outage can start with this client and expose the failed Ping via readiness.
func New(cfg config.RedisConfig) *goredis.Client {
	options := &goredis.Options{
		Addr:         cfg.Address,
		Username:     cfg.Username,
		Password:     cfg.Password,
		DB:           cfg.Database,
		DialTimeout:  cfg.DialTimeout,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
	}
	if cfg.UseTLS {
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return goredis.NewClient(options)
}

func Open(ctx context.Context, cfg config.RedisConfig) (*goredis.Client, error) {
	client := New(cfg)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	return client, nil
}
