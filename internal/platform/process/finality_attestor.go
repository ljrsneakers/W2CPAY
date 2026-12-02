package process

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityattestor"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/heartbeat"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/postgres"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

const finalityAttestorDatabaseCloseTimeout = 2 * time.Second

var (
	errFinalityAttestorInitialCyclePending = errors.New(
		"finality attestation initial cycle has not completed",
	)
	errFinalityAttestorRunnerStopped = errors.New(
		"finality attestation scheduler stopped unexpectedly",
	)
	errFinalityAttestorHeartbeatStopped = errors.New(
		"finality attestation heartbeat stopped unexpectedly",
	)
)

type finalityAttestorRunner interface {
	Run(context.Context) error
	Check(context.Context) error
	InitialDone() <-chan struct{}
}

type finalityAttestorDatabasePinger interface {
	Ping(context.Context) error
}

type finalityAttestorReadinessMarker interface {
	MarkSuccess() error
}

// RunFinalityAttestorProcess composes one least-privilege PostgreSQL session
// identity with the TRON collector and scheduler. session_user, not process
// configuration, determines the sole provider group this process may claim.
// This process has no Redis dependency and has no quorum-evaluation or payment
// state transition capability.
func RunFinalityAttestorProcess() error {
	if err := Harden(); err != nil {
		return err
	}
	cfg, err := config.Load(config.ComponentFinalityAttestor)
	if err != nil {
		return err
	}
	defer cfg.WipeSecrets()

	logger := logging.New(
		os.Stdout,
		cfg.LogLevel,
		cfg.Component,
		cfg.Environment,
	)
	marker, err := heartbeat.New(cfg.HeartbeatFile)
	if err != nil {
		return err
	}
	ctx, stop := processruntime.SignalContext(context.Background())
	defer stop()

	connectCtx, cancelConnect := context.WithTimeout(
		ctx,
		cfg.DependencyTimeout,
	)
	database, err := postgres.Open(connectCtx, cfg.Database)
	cancelConnect()
	if err != nil {
		return err
	}
	databaseNeedsClose := true
	defer func() {
		if databaseNeedsClose {
			database.Close()
		}
	}()

	repository, err := finalityattestor.NewPostgresRepository(database)
	if err != nil {
		return err
	}
	collector, err := finalityattestor.NewTRONCollector()
	if err != nil {
		return err
	}
	runner, err := finalityattestor.NewRunner(
		repository,
		collector,
		finalityattestor.RunnerOptions{
			Interval:       cfg.FinalityAttestor.PollInterval,
			RunTimeout:     cfg.FinalityAttestor.RunTimeout,
			BatchSize:      cfg.FinalityAttestor.BatchSize,
			MaxConcurrency: cfg.FinalityAttestor.MaxConcurrency,
			Logger:         logger,
		},
	)
	if err != nil {
		return err
	}

	logger.Info("finality attestor started")
	runErr := runFinalityAttestorLoops(
		ctx,
		runner,
		func(heartbeatCtx context.Context) error {
			return processruntime.RunHeartbeat(
				heartbeatCtx,
				logger,
				config.ComponentFinalityAttestor,
				cfg.HeartbeatInterval,
				cfg.DependencyTimeout,
				func(checkCtx context.Context) error {
					return checkFinalityAttestorReadiness(
						checkCtx,
						database,
						runner,
						marker,
					)
				},
			)
		},
		cfg.ShutdownTimeout,
	)

	databaseNeedsClose = false
	closeErr := closeFinalityAttestorDatabase(
		database.Close,
		minDuration(
			finalityAttestorDatabaseCloseTimeout,
			cfg.ShutdownTimeout,
		),
	)
	return errors.Join(runErr, closeErr)
}

func checkFinalityAttestorReadiness(
	ctx context.Context,
	database finalityAttestorDatabasePinger,
	runner finalityAttestorRunner,
	marker finalityAttestorReadinessMarker,
) error {
	if ctx == nil ||
		database == nil ||
		runner == nil ||
		marker == nil {
		return errors.New(
			"finality attestor readiness dependencies are required",
		)
	}
	if err := database.Ping(ctx); err != nil {
		// Dependency errors may contain connection metadata. Keep the
		// heartbeat-visible classification bounded.
		return errors.New("finality attestor database is unavailable")
	}
	initialDone := runner.InitialDone()
	if initialDone == nil {
		return errors.New(
			"finality attestation initial-cycle signal is unavailable",
		)
	}
	select {
	case <-initialDone:
	default:
		return errFinalityAttestorInitialCyclePending
	}
	if err := runner.Check(ctx); err != nil {
		return fmt.Errorf(
			"finality attestation scheduler health check: %w",
			err,
		)
	}
	return marker.MarkSuccess()
}

func runFinalityAttestorLoops(
	ctx context.Context,
	runner finalityAttestorRunner,
	runHeartbeat func(context.Context) error,
	shutdownTimeout time.Duration,
) error {
	if ctx == nil || runner == nil || runHeartbeat == nil {
		return errors.New("finality attestor loop dependencies are required")
	}
	if shutdownTimeout <= 0 {
		return errors.New(
			"finality attestor shutdown timeout must be positive",
		)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	runnerDone := make(chan error, 1)
	heartbeatDone := make(chan error, 1)
	go func() {
		runnerDone <- runner.Run(runCtx)
	}()
	go func() {
		heartbeatDone <- runHeartbeat(runCtx)
	}()

	runnerFinished := false
	heartbeatFinished := false
	var primaryErr error
	select {
	case runnerErr := <-runnerDone:
		runnerFinished = true
		if runnerErr != nil {
			primaryErr = runnerErr
		} else if ctx.Err() == nil {
			primaryErr = errFinalityAttestorRunnerStopped
		}
	case heartbeatErr := <-heartbeatDone:
		heartbeatFinished = true
		if heartbeatErr != nil {
			primaryErr = heartbeatErr
		} else if ctx.Err() == nil {
			primaryErr = errFinalityAttestorHeartbeatStopped
		}
	case <-ctx.Done():
	}
	cancel()

	shutdownErr := waitForFinalityAttestorShutdown(
		runnerDone,
		heartbeatDone,
		runnerFinished,
		heartbeatFinished,
		shutdownTimeout,
	)
	return errors.Join(primaryErr, shutdownErr)
}

func waitForFinalityAttestorShutdown(
	runnerDone <-chan error,
	heartbeatDone <-chan error,
	runnerFinished bool,
	heartbeatFinished bool,
	timeout time.Duration,
) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var shutdownErrors []error
	for !runnerFinished || !heartbeatFinished {
		select {
		case err := <-runnerDone:
			runnerFinished = true
			if err != nil {
				shutdownErrors = append(
					shutdownErrors,
					fmt.Errorf(
						"finality attestation scheduler shutdown: %w",
						err,
					),
				)
			}
		case err := <-heartbeatDone:
			heartbeatFinished = true
			if err != nil {
				shutdownErrors = append(
					shutdownErrors,
					fmt.Errorf(
						"finality attestation heartbeat shutdown: %w",
						err,
					),
				)
			}
		case <-timer.C:
			return errors.Join(
				errors.Join(shutdownErrors...),
				errors.New(
					"finality attestor loops exceeded shutdown timeout",
				),
			)
		}
	}
	return errors.Join(shutdownErrors...)
}

func closeFinalityAttestorDatabase(
	closeFunc func(),
	timeout time.Duration,
) error {
	if closeFunc == nil || timeout <= 0 {
		return errors.New(
			"finality attestor database close contract is invalid",
		)
	}
	closed := make(chan struct{})
	go func() {
		closeFunc()
		close(closed)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-closed:
		return nil
	case <-timer.C:
		return errors.New(
			"finality attestor database pool exceeded close timeout",
		)
	}
}
