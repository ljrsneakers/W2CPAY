package process

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/paymentreconciler"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentreconcilerpg"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/heartbeat"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/postgres"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

const reconcilerDatabaseCloseTimeout = 2 * time.Second

var (
	errReconcilerInitialCyclePending = errors.New(
		"payment reconciler initial cycle has not completed",
	)
	errReconcilerRunnerStopped = errors.New(
		"payment reconciler scheduler stopped unexpectedly",
	)
	errReconcilerHeartbeatStopped = errors.New(
		"payment reconciler heartbeat stopped unexpectedly",
	)
)

type reconcilerRunner interface {
	Run(context.Context) error
	Check(context.Context) error
	InitialDone() <-chan struct{}
}

type reconcilerDatabasePinger interface {
	Ping(context.Context) error
}

type reconcilerReadinessMarker interface {
	MarkSuccess() error
}

// RunReconcilerProcess composes the V29 DB-only scheduler. PostgreSQL owns all
// candidate identity, evidence, locking, MANUAL_REVIEW transition, History and
// Outbox decisions. The process receives only aggregate counters.
func RunReconcilerProcess() error {
	if err := requireLegacyPaymentRuntimeReleaseBoundary(os.Getenv); err != nil {
		return err
	}
	if err := Harden(); err != nil {
		return err
	}
	cfg, err := config.Load(config.ComponentReconciler)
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

	repository, err := paymentreconcilerpg.NewRepository(database)
	if err != nil {
		return err
	}
	runner, err := paymentreconciler.NewRunner(
		repository,
		paymentreconciler.RunnerOptions{
			Interval:       cfg.Reconciler.PollInterval,
			RunTimeout:     cfg.Reconciler.RunTimeout,
			BatchSize:      cfg.Reconciler.BatchSize,
			InitialBackoff: cfg.Reconciler.InitialBackoff,
			StaleAfter: cfg.Reconciler.PollInterval +
				cfg.Reconciler.RunTimeout +
				cfg.HeartbeatInterval,
			Logger: logger,
		},
	)
	if err != nil {
		return err
	}

	logger.Info("payment reconciler started")
	runErr := runReconcilerLoops(
		ctx,
		runner,
		func(heartbeatCtx context.Context) error {
			return processruntime.RunHeartbeat(
				heartbeatCtx,
				logger,
				config.ComponentReconciler,
				cfg.HeartbeatInterval,
				cfg.DependencyTimeout,
				func(checkCtx context.Context) error {
					return checkReconcilerReadiness(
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
	closeErr := closeReconcilerDatabase(
		database.Close,
		minDuration(
			reconcilerDatabaseCloseTimeout,
			cfg.ShutdownTimeout,
		),
	)
	return errors.Join(runErr, closeErr)
}

func checkReconcilerReadiness(
	ctx context.Context,
	database reconcilerDatabasePinger,
	runner reconcilerRunner,
	marker reconcilerReadinessMarker,
) error {
	if ctx == nil ||
		database == nil ||
		runner == nil ||
		marker == nil {
		return errors.New(
			"payment reconciler readiness dependencies are required",
		)
	}
	if err := database.Ping(ctx); err != nil {
		return errors.New("payment reconciler database is unavailable")
	}
	initialDone := runner.InitialDone()
	if initialDone == nil {
		return errors.New(
			"payment reconciler initial-cycle signal is unavailable",
		)
	}
	select {
	case <-initialDone:
	default:
		return errReconcilerInitialCyclePending
	}
	if err := runner.Check(ctx); err != nil {
		return fmt.Errorf(
			"payment reconciler scheduler health check: %w",
			err,
		)
	}
	return marker.MarkSuccess()
}

func runReconcilerLoops(
	ctx context.Context,
	runner reconcilerRunner,
	runHeartbeat func(context.Context) error,
	shutdownTimeout time.Duration,
) error {
	if ctx == nil || runner == nil || runHeartbeat == nil {
		return errors.New(
			"payment reconciler loop dependencies are required",
		)
	}
	if shutdownTimeout <= 0 {
		return errors.New(
			"payment reconciler shutdown timeout must be positive",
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
			primaryErr = errReconcilerRunnerStopped
		}
	case heartbeatErr := <-heartbeatDone:
		heartbeatFinished = true
		if heartbeatErr != nil {
			primaryErr = heartbeatErr
		} else if ctx.Err() == nil {
			primaryErr = errReconcilerHeartbeatStopped
		}
	case <-ctx.Done():
	}
	cancel()

	shutdownErr := waitForReconcilerShutdown(
		runnerDone,
		heartbeatDone,
		runnerFinished,
		heartbeatFinished,
		shutdownTimeout,
	)
	return errors.Join(primaryErr, shutdownErr)
}

func waitForReconcilerShutdown(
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
						"payment reconciler scheduler shutdown: %w",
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
						"payment reconciler heartbeat shutdown: %w",
						err,
					),
				)
			}
		case <-timer.C:
			return errors.Join(
				errors.Join(shutdownErrors...),
				errors.New(
					"payment reconciler loops exceeded shutdown timeout",
				),
			)
		}
	}
	return errors.Join(shutdownErrors...)
}

func closeReconcilerDatabase(
	closeFunc func(),
	timeout time.Duration,
) error {
	if closeFunc == nil || timeout <= 0 {
		return errors.New(
			"payment reconciler database close contract is invalid",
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
			"payment reconciler database pool exceeded close timeout",
		)
	}
}
