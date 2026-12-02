// Package process composes runtime dependencies for long-running processes.
package process

import (
	"context"
	"log/slog"
	"os"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/heartbeat"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/postgres"
	redisplatform "github.com/w2cpay/w2c-crypto-pay/internal/platform/redis"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

func RunHeartbeatProcess(component string) error {
	if err := Harden(); err != nil {
		return err
	}

	cfg, err := config.Load(component)
	if err != nil {
		return err
	}
	defer cfg.WipeSecrets()
	logger := logging.New(os.Stdout, cfg.LogLevel, cfg.Component, cfg.Environment)
	marker, err := heartbeat.New(cfg.HeartbeatFile)
	if err != nil {
		return err
	}
	ctx, stop := processruntime.SignalContext(context.Background())
	defer stop()

	connectCtx, cancel := context.WithTimeout(ctx, cfg.DependencyTimeout)
	pool, err := postgres.Open(connectCtx, cfg.Database)
	cancel()
	if err != nil {
		return err
	}
	defer pool.Close()

	connectCtx, cancel = context.WithTimeout(ctx, cfg.DependencyTimeout)
	redisClient, err := redisplatform.Open(connectCtx, cfg.Redis)
	cancel()
	if err != nil {
		return err
	}
	defer func() { _ = redisClient.Close() }()

	logger.Info("process started", slog.String("channel", component))
	return processruntime.RunHeartbeat(
		ctx,
		logger,
		component,
		cfg.HeartbeatInterval,
		cfg.DependencyTimeout,
		func(checkCtx context.Context) error {
			if err := pool.Ping(checkCtx); err != nil {
				return err
			}
			if err := redisClient.Ping(checkCtx).Err(); err != nil {
				return err
			}
			return marker.MarkSuccess()
		},
	)
}
