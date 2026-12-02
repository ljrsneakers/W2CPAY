package process

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/w2cpay/w2c-crypto-pay/internal/chainscanner"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/heartbeat"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/postgres"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

const watcherDatabaseCloseTimeout = 2 * time.Second

var (
	errWatcherInitialCyclePending = errors.New(
		"chain discovery initial cycle has not completed",
	)
	errWatcherRunnerStopped = errors.New(
		"chain discovery scheduler stopped unexpectedly",
	)
	errWatcherHeartbeatStopped = errors.New(
		"chain discovery heartbeat stopped unexpectedly",
	)
)

type watcherRunner interface {
	Run(context.Context) error
	Check(context.Context) error
	InitialDone() <-chan struct{}
}

type watcherDatabasePinger interface {
	Ping(context.Context) error
}

type watcherReadinessMarker interface {
	MarkSuccess() error
}

// RunWatcherProcess composes the PostgreSQL-authoritative scan cursor with a
// secure TRON discovery adapter. Redis is intentionally absent: it may be used
// later for non-authoritative work queues, but it must never gate or store the
// only copy of a chain scan position.
//
// The Watcher is a shadow fact-ingestion process. Its database principal can
// execute only the v27 dual-source discovery functions and the v25 finality
// evaluator; it cannot update Invoice, Allocation, outbox, or payment state
// directly.
func RunWatcherProcess() error {
	if err := Harden(); err != nil {
		return err
	}
	cfg, err := config.Load(config.ComponentDiscoveryCollector)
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
	identityCtx, cancelIdentity := context.WithTimeout(ctx, cfg.DependencyTimeout)
	if err := verifyDiscoveryDatabaseIdentity(
		identityCtx,
		database,
		cfg.Database.URL,
		cfg.Environment,
		cfg.Watcher.CollectorSlot,
	); err != nil {
		cancelIdentity()
		return err
	}
	cancelIdentity()

	repository, err := chainscanner.NewPostgresV3Repository(database)
	if err != nil {
		return err
	}
	factory, err := chainscanner.NewTRONSourceFactoryWithAuth(chainscanner.ProviderAuth{
		Scheme:        cfg.DiscoveryProviderAuth.Scheme,
		CredentialRef: cfg.DiscoveryProviderAuth.CredentialRef,
		APIKey:        cfg.DiscoveryProviderAuth.APIKey,
	})
	if err != nil {
		return err
	}
	runner, err := chainscanner.NewRunner(
		repository,
		factory,
		chainscanner.RunnerOptions{
			Interval:         cfg.Watcher.PollInterval,
			RunTimeout:       cfg.Watcher.RunTimeout,
			BlockWindow:      cfg.Watcher.BlockWindow,
			MaxConcurrency:   cfg.Watcher.MaxConcurrency,
			MaxResponseBytes: cfg.Watcher.MaxResponseSize,
			MaxCursorLag:     uint64(cfg.Watcher.MaxCursorLag),
			Logger:           logger,
		},
	)
	if err != nil {
		return err
	}

	logger.Info("independent single-source chain discovery collector started")
	runErr := runWatcherLoops(
		ctx,
		runner,
		func(heartbeatCtx context.Context) error {
			return processruntime.RunHeartbeat(
				heartbeatCtx,
				logger,
				config.ComponentDiscoveryCollector,
				cfg.HeartbeatInterval,
				cfg.DependencyTimeout,
				func(checkCtx context.Context) error {
					return checkWatcherReadiness(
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
	closeErr := closeWatcherDatabase(
		database.Close,
		minDuration(
			watcherDatabaseCloseTimeout,
			cfg.ShutdownTimeout,
		),
	)
	return errors.Join(runErr, closeErr)
}

type watcherIdentityQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// verifyDiscoveryDatabaseIdentity prevents a collector from starting through
// a proxy, pooler, SET ROLE, or accidentally shared DSN that changes the
// authoritative PostgreSQL identity. The database functions still perform
// their own session_user-to-provider-group binding on every claim and commit.
func verifyDiscoveryDatabaseIdentity(
	ctx context.Context,
	database watcherIdentityQueryer,
	databaseURL string,
	environment string,
	expectedSlot string,
) error {
	if ctx == nil || database == nil {
		return errors.New("discovery database identity boundary is unavailable")
	}
	expected, err := config.DatabaseUsername(databaseURL)
	if err != nil {
		return errors.New("discovery database identity configuration is invalid")
	}
	var sessionUser string
	var currentUser string
	if err := database.QueryRow(
		ctx,
		`SELECT session_user::text, current_user::text`,
	).Scan(&sessionUser, &currentUser); err != nil {
		return errors.New("discovery database identity could not be verified")
	}
	if sessionUser != expected || currentUser != sessionUser {
		return errors.New("discovery database session identity mismatch")
	}
	if environment == "staging" || environment == "production" {
		if !config.ValidDiscoveryLogin(sessionUser) {
			return errors.New("independent discovery database login is required")
		}
	}
	var boundLogin string
	var boundSlot string
	if err := database.QueryRow(
		ctx,
		`SELECT result_login_role_name::text, result_slot::text
FROM chain.assert_tron_discovery_collector_runtime_v3($1::varchar)`,
		expectedSlot,
	).Scan(&boundLogin, &boundSlot); err != nil {
		return errors.New("discovery collector binding could not be verified")
	}
	if boundLogin != sessionUser || boundSlot != expectedSlot {
		return errors.New("discovery collector slot binding mismatch")
	}
	return nil
}

func checkWatcherReadiness(
	ctx context.Context,
	database watcherDatabasePinger,
	runner watcherRunner,
	marker watcherReadinessMarker,
) error {
	if ctx == nil ||
		database == nil ||
		runner == nil ||
		marker == nil {
		return errors.New("watcher readiness dependencies are required")
	}
	if err := database.Ping(ctx); err != nil {
		// Database errors may contain connection metadata. The health path
		// retains only a bounded classification.
		return errors.New("watcher database is unavailable")
	}
	initialDone := runner.InitialDone()
	if initialDone == nil {
		return errors.New(
			"chain discovery initial-cycle signal is unavailable",
		)
	}
	select {
	case <-initialDone:
	default:
		return errWatcherInitialCyclePending
	}
	if err := runner.Check(ctx); err != nil {
		return fmt.Errorf(
			"chain discovery scheduler health check: %w",
			err,
		)
	}
	return marker.MarkSuccess()
}

func runWatcherLoops(
	ctx context.Context,
	runner watcherRunner,
	runHeartbeat func(context.Context) error,
	shutdownTimeout time.Duration,
) error {
	if ctx == nil || runner == nil || runHeartbeat == nil {
		return errors.New("watcher loop dependencies are required")
	}
	if shutdownTimeout <= 0 {
		return errors.New("watcher shutdown timeout must be positive")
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
			primaryErr = errWatcherRunnerStopped
		}
	case heartbeatErr := <-heartbeatDone:
		heartbeatFinished = true
		if heartbeatErr != nil {
			primaryErr = heartbeatErr
		} else if ctx.Err() == nil {
			primaryErr = errWatcherHeartbeatStopped
		}
	case <-ctx.Done():
	}
	cancel()

	shutdownErr := waitForWatcherShutdown(
		runnerDone,
		heartbeatDone,
		runnerFinished,
		heartbeatFinished,
		shutdownTimeout,
	)
	return errors.Join(primaryErr, shutdownErr)
}

func waitForWatcherShutdown(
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
						"chain discovery scheduler shutdown: %w",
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
						"chain discovery heartbeat shutdown: %w",
						err,
					),
				)
			}
		case <-timer.C:
			return errors.Join(
				errors.Join(shutdownErrors...),
				errors.New(
					"watcher loops exceeded shutdown timeout",
				),
			)
		}
	}
	return errors.Join(shutdownErrors...)
}

func closeWatcherDatabase(
	closeFunc func(),
	timeout time.Duration,
) error {
	if closeFunc == nil || timeout <= 0 {
		return errors.New("watcher database close contract is invalid")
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
		return errors.New("watcher database pool exceeded close timeout")
	}
}
