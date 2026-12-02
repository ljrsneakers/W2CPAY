package process

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/fulfillmenthold"
	"github.com/w2cpay/w2c-crypto-pay/internal/fulfillmentholdpg"
	"github.com/w2cpay/w2c-crypto-pay/internal/invoiceexpiry"
	"github.com/w2cpay/w2c-crypto-pay/internal/invoiceexpirypg"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/heartbeat"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/postgres"
	redisplatform "github.com/w2cpay/w2c-crypto-pay/internal/platform/redis"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookchallenge"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookdispatcher"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookdispatcherpg"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhooksecret"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhooksender"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhooktransport"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookverifier"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookverifierpg"
	"github.com/w2cpay/w2c-crypto-pay/internal/worker/noncepurge"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

const (
	workerRuntimeEvidenceInitialBackoff = 5 * time.Second
	workerDatabaseCloseTimeout          = 2 * time.Second
)

// RunWorkerProcess composes runtime-evidence maintenance, invoice expiry,
// durable Webhook dispatch, and the Worker heartbeat. PostgreSQL remains
// authoritative for every state transition; Redis is a readiness dependency
// but is not queue or invoice truth.
func RunWorkerProcess() error {
	if err := Harden(); err != nil {
		return err
	}

	cfg, err := config.Load(config.ComponentWorker)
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

	connectCtx, cancel := context.WithTimeout(ctx, cfg.DependencyTimeout)
	database, err := postgres.Open(connectCtx, cfg.Database)
	cancel()
	if err != nil {
		return err
	}
	databaseNeedsClose := true
	defer func() {
		if databaseNeedsClose {
			database.Close()
		}
	}()

	// Redis is non-authoritative for runtime-evidence retention. Construct a
	// reconnecting client without startup I/O so a Redis outage cannot prevent
	// PostgreSQL maintenance from starting; readiness remains failed until Ping
	// recovers.
	redisClient := redisplatform.New(cfg.Redis)
	defer func() { _ = redisClient.Close() }()

	maintenancePurger, err := noncepurge.NewPostgresPurger(database)
	if err != nil {
		return err
	}
	maintenanceRunner, err := noncepurge.NewRunner(
		maintenancePurger,
		noncepurge.RunnerOptions{
			Interval:   cfg.Worker.APINoncePurgeInterval,
			Timeout:    cfg.Worker.APINoncePurgeRunTimeout,
			BatchSize:  cfg.Worker.APINoncePurgeBatchSize,
			MaxBatches: cfg.Worker.APINoncePurgeMaxBatches,
			InitialBackoff: minDuration(
				workerRuntimeEvidenceInitialBackoff,
				cfg.Worker.APINoncePurgeInterval,
			),
			StaleAfter: cfg.Worker.APINoncePurgeInterval +
				cfg.Worker.APINoncePurgeRunTimeout +
				minDuration(
					cfg.Worker.APINoncePurgeInterval,
					time.Minute,
				),
			Logger: logger,
		},
	)
	if err != nil {
		return err
	}
	expiryRepository, err := invoiceexpirypg.New(database)
	if err != nil {
		return err
	}
	expiryRunner, err := invoiceexpiry.NewRunner(
		expiryRepository,
		invoiceexpiry.Options{
			PollInterval:   cfg.Worker.InvoiceExpiryPollInterval,
			RunTimeout:     cfg.Worker.InvoiceExpiryRunTimeout,
			BatchSize:      cfg.Worker.InvoiceExpiryBatchSize,
			InitialBackoff: cfg.Worker.InvoiceExpiryInitialBackoff,
			StaleAfter: cfg.Worker.InvoiceExpiryPollInterval +
				cfg.Worker.InvoiceExpiryRunTimeout +
				minDuration(cfg.Worker.InvoiceExpiryPollInterval, time.Minute),
			Logger: logger,
		},
	)
	if err != nil {
		return err
	}
	webhookSecretManager, err := webhooksecret.New(
		cfg.Secrets.ConfigEncryptionKey,
		1,
	)
	if err != nil {
		return err
	}
	defer webhookSecretManager.Wipe()
	webhookHTTPS, err := webhooktransport.New(webhooktransport.Options{
		ConnectTimeout:        cfg.Worker.WebhookConnectTimeout,
		ResponseHeaderTimeout: cfg.Worker.WebhookConnectTimeout,
		RequestTimeout:        cfg.Worker.WebhookRequestTimeout,
		MaxResponseBytes:      int64(cfg.Worker.WebhookMaxResponseBytes),
		MaxRedirects:          cfg.Worker.WebhookMaxRedirects,
	})
	if err != nil {
		return err
	}
	webhookSender, err := webhooksender.New(
		webhookSecretManager,
		webhookHTTPS,
	)
	if err != nil {
		return err
	}
	webhookRepository, err := webhookdispatcherpg.New(database)
	if err != nil {
		return err
	}
	webhookRunner, err := webhookdispatcher.NewRunner(
		webhookRepository,
		webhookSender,
		webhookdispatcher.RunnerOptions{
			PollInterval:   cfg.Worker.WebhookPollInterval,
			RunTimeout:     cfg.Worker.WebhookRunTimeout,
			SendTimeout:    cfg.Worker.WebhookRequestTimeout,
			LeaseDuration:  cfg.Worker.WebhookLeaseDuration,
			BatchSize:      cfg.Worker.WebhookBatchSize,
			MaxConcurrency: cfg.Worker.WebhookMaxConcurrency,
			InitialBackoff: minDuration(
				time.Second,
				cfg.Worker.WebhookPollInterval,
			),
			StaleAfter: cfg.Worker.WebhookPollInterval +
				cfg.Worker.WebhookRunTimeout +
				minDuration(cfg.Worker.WebhookPollInterval, time.Minute),
			Logger: logger,
		},
	)
	if err != nil {
		return err
	}
	challengeManager, err := webhookchallenge.New(cfg.Secrets.ConfigEncryptionKey, 1)
	if err != nil {
		return err
	}
	defer challengeManager.Wipe()
	verificationRepository, err := webhookverifierpg.New(database, challengeManager)
	if err != nil {
		return err
	}
	verificationClient, err := webhookverifier.New(cfg.Worker.WebhookVerificationRequestTimeout)
	if err != nil {
		return err
	}
	verificationOwner, err := id.NewUUIDv7()
	if err != nil {
		return err
	}
	verificationRunner, err := webhookverifier.NewScheduler(verificationRepository, verificationClient, verificationOwner, webhookverifier.SchedulerOptions{
		PollInterval:   cfg.Worker.WebhookVerificationPollInterval,
		RunTimeout:     cfg.Worker.WebhookVerificationRunTimeout,
		LeaseDuration:  cfg.Worker.WebhookVerificationLeaseDuration,
		MaxConcurrency: cfg.Worker.WebhookVerificationMaxConcurrency,
		StaleAfter:     cfg.Worker.WebhookVerificationPollInterval + cfg.Worker.WebhookVerificationRunTimeout + minDuration(cfg.Worker.WebhookVerificationPollInterval, time.Minute),
		Logger:         logger,
	})
	if err != nil {
		return err
	}
	holdRepository, err := fulfillmentholdpg.New(database)
	if err != nil {
		return err
	}
	holdRunner, err := fulfillmenthold.NewRunner(holdRepository, fulfillmenthold.Options{
		PollInterval:   cfg.Worker.FulfillmentHoldPollInterval,
		RunTimeout:     cfg.Worker.FulfillmentHoldRunTimeout,
		BatchSize:      cfg.Worker.FulfillmentHoldBatchSize,
		InitialBackoff: cfg.Worker.FulfillmentHoldInitialBackoff,
		StaleAfter:     cfg.Worker.FulfillmentHoldPollInterval + cfg.Worker.FulfillmentHoldRunTimeout + minDuration(cfg.Worker.FulfillmentHoldPollInterval, time.Minute),
		Logger:         logger,
	})
	if err != nil {
		return err
	}
	workerRunner, err := newCombinedWorkerRunner(
		maintenanceRunner,
		expiryRunner,
		webhookRunner,
		verificationRunner,
		holdRunner,
	)
	if err != nil {
		return err
	}

	logger.Info("worker started")
	runErr := runWorkerLoops(
		ctx,
		logger,
		workerRunner,
		cfg.HeartbeatInterval,
		cfg.DependencyTimeout,
		cfg.ShutdownTimeout,
		func(checkCtx context.Context) error {
			if err := database.Ping(checkCtx); err != nil {
				return fmt.Errorf("database health check: %w", err)
			}
			if err := redisClient.Ping(checkCtx).Err(); err != nil {
				return fmt.Errorf("redis health check: %w", err)
			}
			if err := maintenanceRunner.Check(checkCtx); err != nil {
				return err
			}
			if err := expiryRunner.Check(checkCtx); err != nil {
				return err
			}
			if err := webhookRunner.Check(checkCtx); err != nil {
				return err
			}
			if err := verificationRunner.Check(checkCtx); err != nil {
				return err
			}
			if err := holdRunner.Check(checkCtx); err != nil {
				return err
			}
			return marker.MarkSuccess()
		},
	)
	databaseNeedsClose = false
	closeErr := closeWorkerDatabase(
		database.Close,
		minDuration(workerDatabaseCloseTimeout, cfg.ShutdownTimeout),
	)
	return errors.Join(runErr, closeErr)
}

func runWorkerLoops(
	ctx context.Context,
	logger *slog.Logger,
	maintenanceRunner workerRunner,
	heartbeatInterval time.Duration,
	dependencyTimeout time.Duration,
	shutdownTimeout time.Duration,
	heartbeatCheck func(context.Context) error,
) error {
	if ctx == nil {
		return errors.New("worker context is required")
	}
	if logger == nil || maintenanceRunner == nil || heartbeatCheck == nil {
		return errors.New("worker loop dependencies are required")
	}
	if heartbeatInterval <= 0 || dependencyTimeout <= 0 {
		return errors.New("worker heartbeat timing must be positive")
	}
	if shutdownTimeout <= 0 {
		return errors.New("worker shutdown timeout must be positive")
	}

	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	maintenanceDone := make(chan error, 1)
	go func() {
		maintenanceDone <- maintenanceRunner.Run(workerCtx)
	}()

	select {
	case <-maintenanceRunner.InitialDone():
	case maintenanceErr := <-maintenanceDone:
		cancel()
		if maintenanceErr == nil && ctx.Err() == nil {
			return errors.New(
				"runtime evidence maintenance scheduler stopped before initialization",
			)
		}
		return maintenanceErr
	case <-ctx.Done():
		cancel()
		return waitForInitialWorkerShutdown(
			maintenanceDone,
			shutdownTimeout,
		)
	}

	heartbeatDone := make(chan error, 1)
	go func() {
		heartbeatDone <- processruntime.RunHeartbeat(
			workerCtx,
			logger,
			config.ComponentWorker,
			heartbeatInterval,
			dependencyTimeout,
			heartbeatCheck,
		)
	}()

	maintenanceFinished := false
	heartbeatFinished := false
	var primaryErr error
	select {
	case maintenanceErr := <-maintenanceDone:
		maintenanceFinished = true
		if maintenanceErr != nil {
			primaryErr = maintenanceErr
		} else if ctx.Err() == nil {
			primaryErr = errors.New(
				"runtime evidence maintenance scheduler stopped unexpectedly",
			)
		}
	case heartbeatErr := <-heartbeatDone:
		heartbeatFinished = true
		if heartbeatErr != nil {
			primaryErr = heartbeatErr
		} else if ctx.Err() == nil {
			primaryErr = errors.New("worker heartbeat stopped unexpectedly")
		}
	case <-ctx.Done():
	}
	cancel()

	shutdownErr := waitForWorkerShutdown(
		maintenanceDone,
		heartbeatDone,
		maintenanceFinished,
		heartbeatFinished,
		shutdownTimeout,
	)
	return errors.Join(primaryErr, shutdownErr)
}

type workerRunner interface {
	Run(context.Context) error
	InitialDone() <-chan struct{}
}

type combinedWorkerRunner struct {
	runners     []workerRunner
	initialDone chan struct{}
	initialOnce sync.Once
}

func newCombinedWorkerRunner(runners ...workerRunner) (*combinedWorkerRunner, error) {
	if len(runners) < 1 {
		return nil, errors.New("at least one Worker runner is required")
	}
	cloned := make([]workerRunner, len(runners))
	for index, runner := range runners {
		if runner == nil || runner.InitialDone() == nil {
			return nil, errors.New("Worker runner dependency is invalid")
		}
		cloned[index] = runner
	}
	return &combinedWorkerRunner{
		runners:     cloned,
		initialDone: make(chan struct{}),
	}, nil
}

func (runner *combinedWorkerRunner) InitialDone() <-chan struct{} {
	if runner == nil {
		return nil
	}
	return runner.initialDone
}

func (runner *combinedWorkerRunner) Run(ctx context.Context) error {
	if runner == nil || ctx == nil || len(runner.runners) == 0 {
		return errors.New("combined Worker runner is invalid")
	}
	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	done := make(chan error, len(runner.runners))
	initialized := make(chan struct{}, len(runner.runners))
	for _, childRunner := range runner.runners {
		child := childRunner
		go func() { done <- child.Run(workerCtx) }()
		go func() {
			select {
			case <-child.InitialDone():
				initialized <- struct{}{}
			case <-workerCtx.Done():
			}
		}()
	}

	initialCount := 0
	for initialCount < len(runner.runners) {
		select {
		case <-initialized:
			initialCount++
		case err := <-done:
			cancel()
			return err
		case <-ctx.Done():
			cancel()
			return nil
		}
	}
	runner.initialOnce.Do(func() { close(runner.initialDone) })

	select {
	case err := <-done:
		cancel()
		return err
	case <-ctx.Done():
		cancel()
		var shutdownErrors []error
		for range runner.runners {
			if err := <-done; err != nil {
				shutdownErrors = append(shutdownErrors, err)
			}
		}
		return errors.Join(shutdownErrors...)
	}
}

func waitForInitialWorkerShutdown(
	maintenanceDone <-chan error,
	timeout time.Duration,
) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-maintenanceDone:
		return err
	case <-timer.C:
		return errors.New(
			"runtime evidence maintenance scheduler exceeded shutdown timeout",
		)
	}
}

func waitForWorkerShutdown(
	maintenanceDone <-chan error,
	heartbeatDone <-chan error,
	maintenanceFinished bool,
	heartbeatFinished bool,
	timeout time.Duration,
) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var shutdownErrors []error
	for !maintenanceFinished || !heartbeatFinished {
		select {
		case err := <-maintenanceDone:
			maintenanceFinished = true
			if err != nil {
				shutdownErrors = append(
					shutdownErrors,
					fmt.Errorf(
						"runtime evidence maintenance scheduler shutdown: %w",
						err,
					),
				)
			}
		case err := <-heartbeatDone:
			heartbeatFinished = true
			if err != nil {
				shutdownErrors = append(
					shutdownErrors,
					fmt.Errorf("worker heartbeat shutdown: %w", err),
				)
			}
		case <-timer.C:
			return errors.Join(
				errors.Join(shutdownErrors...),
				errors.New("worker loops exceeded shutdown timeout"),
			)
		}
	}
	return errors.Join(shutdownErrors...)
}

func minDuration(left, right time.Duration) time.Duration {
	if left < right {
		return left
	}
	return right
}

func closeWorkerDatabase(closeFunc func(), timeout time.Duration) error {
	if closeFunc == nil || timeout <= 0 {
		return errors.New("worker database close contract is invalid")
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
		return errors.New("worker database pool exceeded close timeout")
	}
}
