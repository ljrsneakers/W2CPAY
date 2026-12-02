package process

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/discoverypromoter"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/heartbeat"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/postgres"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

// RunDiscoveryPromoterProcess starts a database-only canonical promotion
// scheduler. It has no TRON endpoint, provider credential, or chain fact input.
func RunDiscoveryPromoterProcess() error {
	if err := Harden(); err != nil {
		return err
	}
	cfg, err := config.Load(config.ComponentDiscoveryPromoter)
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
	repository, err := discoverypromoter.NewRepository(database)
	if err != nil {
		return err
	}
	runner, err := discoverypromoter.NewRunner(repository, discoverypromoter.Options{Interval: cfg.DiscoveryPromoter.PollInterval, RunTimeout: cfg.DiscoveryPromoter.RunTimeout, Lease: cfg.DiscoveryPromoter.Lease, StaleAfter: cfg.DiscoveryPromoter.PollInterval + cfg.DiscoveryPromoter.RunTimeout + cfg.HeartbeatInterval, Logger: logger})
	if err != nil {
		return err
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	runnerDone, heartbeatDone := make(chan error, 1), make(chan error, 1)
	go func() { runnerDone <- runner.Run(runCtx) }()
	go func() {
		heartbeatDone <- processruntime.RunHeartbeat(runCtx, logger, config.ComponentDiscoveryPromoter, cfg.HeartbeatInterval, cfg.DependencyTimeout, func(checkCtx context.Context) error {
			if err := database.Ping(checkCtx); err != nil {
				return errors.New("discovery promoter database is unavailable")
			}
			select {
			case <-runner.InitialDone():
			default:
				return errors.New("discovery promoter initial cycle has not completed")
			}
			if err := runner.Check(checkCtx); err != nil {
				return fmt.Errorf("discovery promoter readiness: %w", err)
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
			return errors.Join(err, errors.New("discovery promoter shutdown timed out"))
		}
	}
	return err
}
