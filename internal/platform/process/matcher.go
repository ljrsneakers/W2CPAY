package process

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/paymentmatcher"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentmatcherpg"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/heartbeat"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/postgres"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

const matcherDatabaseCloseTimeout = 2 * time.Second

var (
	errMatcherInitialCyclePending = errors.New(
		"payment matcher initial cycle has not completed",
	)
	errMatcherRunnerStopped = errors.New(
		"payment matcher scheduler stopped unexpectedly",
	)
	errMatcherHeartbeatStopped = errors.New(
		"payment matcher heartbeat stopped unexpectedly",
	)
)

type matcherRunner interface {
	Run(context.Context) error
	Check(context.Context) error
	InitialDone() <-chan struct{}
}

type matcherDatabasePinger interface {
	Ping(context.Context) error
}

type matcherReadinessMarker interface {
	MarkSuccess() error
}

// RunMatcherProcess composes a DB-only least-privilege scheduler. The process
// has no Redis, provider, API, JWT, encryption-key or network-egress
// dependency. PostgreSQL SECURITY DEFINER functions own every payment
// identity, exact-amount, finality and state-transition decision.
func RunMatcherProcess() error {
	if err := requireLegacyPaymentRuntimeReleaseBoundary(os.Getenv); err != nil {
		return err
	}
	if err := Harden(); err != nil {
		return err
	}
	cfg, err := config.Load(config.ComponentMatcher)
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

	repository, err := paymentmatcherpg.NewRepository(database)
	if err != nil {
		return err
	}
	runner, err := paymentmatcher.NewRunner(
		repository,
		paymentmatcher.RunnerOptions{
			Interval:       cfg.Matcher.PollInterval,
			RunTimeout:     cfg.Matcher.RunTimeout,
			BatchSize:      cfg.Matcher.BatchSize,
			InitialBackoff: cfg.Matcher.InitialBackoff,
			StaleAfter: cfg.Matcher.PollInterval +
				cfg.Matcher.RunTimeout +
				cfg.HeartbeatInterval,
			Logger: logger,
		},
	)
	if err != nil {
		return err
	}

	logger.Info("payment matcher started")
	runErr := runMatcherLoops(
		ctx,
		runner,
		func(heartbeatCtx context.Context) error {
			return processruntime.RunHeartbeat(
				heartbeatCtx,
				logger,
				config.ComponentMatcher,
				cfg.HeartbeatInterval,
				cfg.DependencyTimeout,
				func(checkCtx context.Context) error {
					return checkMatcherReadiness(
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
	closeErr := closeMatcherDatabase(
		database.Close,
		minDuration(
			matcherDatabaseCloseTimeout,
			cfg.ShutdownTimeout,
		),
	)
	return errors.Join(runErr, closeErr)
}

func checkMatcherReadiness(
	ctx context.Context,
	database matcherDatabasePinger,
	runner matcherRunner,
	marker matcherReadinessMarker,
) error {
	if ctx == nil ||
		database == nil ||
		runner == nil ||
		marker == nil {
		return errors.New(
			"payment matcher readiness dependencies are required",
		)
	}
	if err := database.Ping(ctx); err != nil {
		// Dependency errors may contain connection metadata. Keep the
		// heartbeat-visible classification bounded.
		return errors.New("payment matcher database is unavailable")
	}
	initialDone := runner.InitialDone()
	if initialDone == nil {
		return errors.New(
			"payment matcher initial-cycle signal is unavailable",
		)
	}
	select {
	case <-initialDone:
	default:
		return errMatcherInitialCyclePending
	}
	if err := runner.Check(ctx); err != nil {
		return fmt.Errorf(
			"payment matcher scheduler health check: %w",
			err,
		)
	}
	return marker.MarkSuccess()
}

func runMatcherLoops(
	ctx context.Context,
	runner matcherRunner,
	runHeartbeat func(context.Context) error,
	shutdownTimeout time.Duration,
) error {
	if ctx == nil || runner == nil || runHeartbeat == nil {
		return errors.New("payment matcher loop dependencies are required")
	}
	if shutdownTimeout <= 0 {
		return errors.New(
			"payment matcher shutdown timeout must be positive",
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
			primaryErr = errMatcherRunnerStopped
		}
	case heartbeatErr := <-heartbeatDone:
		heartbeatFinished = true
		if heartbeatErr != nil {
			primaryErr = heartbeatErr
		} else if ctx.Err() == nil {
			primaryErr = errMatcherHeartbeatStopped
		}
	case <-ctx.Done():
	}
	cancel()

	shutdownErr := waitForMatcherShutdown(
		runnerDone,
		heartbeatDone,
		runnerFinished,
		heartbeatFinished,
		shutdownTimeout,
	)
	return errors.Join(primaryErr, shutdownErr)
}

func waitForMatcherShutdown(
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
						"payment matcher scheduler shutdown: %w",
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
						"payment matcher heartbeat shutdown: %w",
						err,
					),
				)
			}
		case <-timer.C:
			return errors.Join(
				errors.Join(shutdownErrors...),
				errors.New(
					"payment matcher loops exceeded shutdown timeout",
				),
			)
		}
	}
	return errors.Join(shutdownErrors...)
}

func closeMatcherDatabase(
	closeFunc func(),
	timeout time.Duration,
) error {
	if closeFunc == nil || timeout <= 0 {
		return errors.New(
			"payment matcher database close contract is invalid",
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
			"payment matcher database pool exceeded close timeout",
		)
	}
}
