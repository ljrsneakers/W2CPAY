package process

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/discoveryaggregator"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/heartbeat"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/postgres"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

// RunDiscoveryAggregatorProcess starts a database-only comparison scheduler.
// Its configuration deliberately has no TRON endpoint or provider credential.
func RunDiscoveryAggregatorProcess() error {
	if err := Harden(); err != nil {
		return err
	}
	cfg, err := config.Load(config.ComponentDiscoveryAggregator)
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
	database, err := postgres.Open(connectCtx, cfg.Database)
	cancel()
	if err != nil {
		return err
	}
	defer database.Close()
	repository, err := discoveryaggregator.NewRepository(database)
	if err != nil {
		return err
	}
	runner, err := discoveryaggregator.NewRunner(repository, discoveryaggregator.Options{Interval: cfg.DiscoveryAggregator.PollInterval, RunTimeout: cfg.DiscoveryAggregator.RunTimeout, Lease: cfg.DiscoveryAggregator.Lease, StaleAfter: cfg.DiscoveryAggregator.PollInterval + cfg.DiscoveryAggregator.RunTimeout + cfg.HeartbeatInterval, Logger: logger})
	if err != nil {
		return err
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	runnerDone := make(chan error, 1)
	heartbeatDone := make(chan error, 1)
	go func() { runnerDone <- runner.Run(runCtx) }()
	go func() {
		heartbeatDone <- processruntime.RunHeartbeat(runCtx, logger, config.ComponentDiscoveryAggregator, cfg.HeartbeatInterval, cfg.DependencyTimeout, func(checkCtx context.Context) error {
			if err := database.Ping(checkCtx); err != nil {
				return errors.New("discovery aggregator database is unavailable")
			}
			select {
			case <-runner.InitialDone():
			default:
				return errors.New("discovery aggregator initial cycle has not completed")
			}
			if err := runner.Check(checkCtx); err != nil {
				return fmt.Errorf("discovery aggregator readiness: %w", err)
			}
			return marker.MarkSuccess()
		})
	}()
	runnerFinished, heartbeatFinished := false, false
	select {
	case err = <-runnerDone:
		runnerFinished = true
	case err = <-heartbeatDone:
		heartbeatFinished = true
	case <-ctx.Done():
		err = nil
	}
	cancelRun()
	timer := time.NewTimer(cfg.ShutdownTimeout)
	defer timer.Stop()
	for !runnerFinished || !heartbeatFinished {
		select {
		case <-runnerDone:
			runnerFinished = true
		case <-heartbeatDone:
			heartbeatFinished = true
		case <-timer.C:
			return errors.Join(err, errors.New("discovery aggregator shutdown timed out"))
		}
	}
	return err
}
