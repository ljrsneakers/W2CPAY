package process

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscoordinatorpgv1"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/heartbeat"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

const finalityExactPaidCoordinatorComponent = "finality-exact-paid-coordinator"

type finalityExactPaidCoordinatorConfig struct {
	environment          string
	admissionDatabaseURL string
	fenceDatabaseURL     string
	workflowDatabaseURL  string
	principalID          string
	businessRootID       string
	poolMaxConnections   int32
	deliveryPollInterval time.Duration
	deliveryTimeout      time.Duration
	deliveryLease        time.Duration
	deliveryRetryDelay   time.Duration
	dependencyTimeout    time.Duration
	heartbeatInterval    time.Duration
	shutdownTimeout      time.Duration
	heartbeatFile        string
}

// RunFinalityExactPaidCoordinatorProcess owns the sole production assembly and
// all three capability pools. It exposes no HTTP listener, raw SQL, migration,
// HSM, or payment-writer surface.
func RunFinalityExactPaidCoordinatorProcess() error {
	if err := Harden(); err != nil {
		return err
	}
	cfg, err := loadFinalityExactPaidCoordinatorConfig(os.Getenv, os.ReadFile)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With(
		slog.String("component", finalityExactPaidCoordinatorComponent),
	)
	marker, err := heartbeat.New(cfg.heartbeatFile)
	if err != nil {
		return err
	}
	ctx, stop := processruntime.SignalContext(context.Background())
	defer stop()
	connectCtx, cancelConnect := context.WithTimeout(ctx, cfg.dependencyTimeout)
	service, err := finalityanchorwitnesscoordinatorpgv1.Open(
		connectCtx,
		finalityanchorwitnesscoordinatorpgv1.ConfigV1{
			Environment:                 cfg.environment,
			AdmissionDatabaseURL:        cfg.admissionDatabaseURL,
			FenceConsumptionDatabaseURL: cfg.fenceDatabaseURL,
			ExactPaidDatabaseURL:        cfg.workflowDatabaseURL,
			PoolMaxConnections:          cfg.poolMaxConnections,
			PrincipalID:                 cfg.principalID,
			BusinessRootID:              cfg.businessRootID,
		},
	)
	cancelConnect()
	if err != nil {
		return err
	}
	deliveryRunner, err := finalityanchorwitnesscoordinatorpgv1.NewDeliveryRunnerV1(
		service,
		cfg.principalID,
		cfg.deliveryLease,
		cfg.deliveryRetryDelay,
	)
	if err != nil {
		shutdownCtx, cancelShutdown := context.WithTimeout(
			context.Background(), cfg.shutdownTimeout,
		)
		closeErr := service.Close(shutdownCtx)
		cancelShutdown()
		return errors.Join(err, closeErr)
	}

	logger.Info("finality exact-paid coordinator started")
	deliveryDone := make(chan error, 1)
	heartbeatDone := make(chan error, 1)
	go func() {
		deliveryDone <- deliveryRunner.Run(
			ctx, cfg.deliveryPollInterval, cfg.deliveryTimeout,
		)
	}()
	go func() {
		heartbeatDone <- runFinalityExactPaidReadinessV1(
			ctx,
			deliveryRunner.InitialDone(),
			cfg.heartbeatInterval,
			cfg.dependencyTimeout,
			func(checkCtx context.Context) error {
				if err := service.Check(checkCtx); err != nil {
					return errors.New("finality exact-paid coordinator database pools are unavailable")
				}
				if err := marker.MarkSuccess(); err != nil {
					return err
				}
				logger.Info(
					"process heartbeat",
					slog.String("channel", finalityExactPaidCoordinatorComponent),
				)
				return nil
			},
		)
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case deliveryErr := <-deliveryDone:
		if deliveryErr != nil {
			runErr = deliveryErr
		} else {
			runErr = errors.New("finality exact-paid coordinator delivery stopped unexpectedly")
		}
		stop()
	case heartbeatErr := <-heartbeatDone:
		if heartbeatErr != nil {
			runErr = heartbeatErr
		} else {
			runErr = errors.New("finality exact-paid coordinator heartbeat stopped unexpectedly")
		}
		stop()
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(
		context.Background(), cfg.shutdownTimeout,
	)
	closeErr := service.Close(shutdownCtx)
	cancelShutdown()
	logger.Info("finality exact-paid coordinator stopped")
	return errors.Join(runErr, closeErr)
}

func runFinalityExactPaidReadinessV1(
	ctx context.Context,
	initialDone <-chan struct{},
	interval time.Duration,
	timeout time.Duration,
	check func(context.Context) error,
) error {
	if ctx == nil || initialDone == nil || interval <= 0 || timeout <= 0 || check == nil {
		return errors.New("finality exact-paid coordinator readiness configuration rejected")
	}
	select {
	case <-ctx.Done():
		return nil
	case <-initialDone:
	}
	runCheck := func() error {
		checkCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := check(checkCtx); err != nil {
			return fmt.Errorf("finality exact-paid coordinator readiness failed: %w", err)
		}
		return nil
	}
	if err := runCheck(); err != nil {
		return err
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := runCheck(); err != nil {
				return err
			}
		}
	}
}

func loadFinalityExactPaidCoordinatorConfig(
	getenv func(string) string,
	readFile func(string) ([]byte, error),
) (finalityExactPaidCoordinatorConfig, error) {
	var result finalityExactPaidCoordinatorConfig
	if getenv == nil || readFile == nil {
		return result, errors.New("finality exact-paid coordinator configuration source is required")
	}
	result.environment = strings.TrimSpace(getenv("W2CPAY_ENVIRONMENT"))
	switch result.environment {
	case "development", "test", "staging", "production":
	default:
		return result, errors.New("finality exact-paid coordinator environment rejected")
	}
	var err error
	result.admissionDatabaseURL, err = coordinatorSecretValue(
		getenv, readFile, "W2CPAY_FA_ADMISSION_DATABASE_URL",
	)
	if err != nil {
		return result, err
	}
	result.fenceDatabaseURL, err = coordinatorSecretValue(
		getenv, readFile, "W2CPAY_FA_FENCE_CONSUMPTION_DATABASE_URL",
	)
	if err != nil {
		return result, err
	}
	result.workflowDatabaseURL, err = coordinatorSecretValue(
		getenv, readFile, "W2CPAY_FA_EXACT_PAID_DATABASE_URL",
	)
	if err != nil {
		return result, err
	}
	databaseIdentities := []struct {
		value        string
		expectedRole string
	}{
		{result.admissionDatabaseURL, "w2cpay_fa_admission_login"},
		{result.fenceDatabaseURL, "w2cpay_fa_fence_consumption_login"},
		{result.workflowDatabaseURL, "w2cpay_fa_exact_paid_workflow_login"},
	}
	var sharedTarget string
	for _, identity := range databaseIdentities {
		username, usernameErr := config.DatabaseUsername(identity.value)
		if usernameErr != nil || username != identity.expectedRole {
			return result, errors.New("finality exact-paid coordinator database identity rejected")
		}
		target, targetErr := coordinatorDatabaseTarget(identity.value)
		if targetErr != nil {
			return result, errors.New("finality exact-paid coordinator database target rejected")
		}
		if sharedTarget == "" {
			sharedTarget = target
		} else if target != sharedTarget {
			return result, errors.New("finality exact-paid coordinator database targets must match")
		}
	}
	result.principalID = strings.TrimSpace(getenv("W2CPAY_FA_PRINCIPAL_ID"))
	result.businessRootID = strings.TrimSpace(getenv("W2CPAY_FA_BUSINESS_ROOT_ID"))
	if !coordinatorIdentifierOK(result.principalID) ||
		!coordinatorIdentifierOK(result.businessRootID) {
		return result, errors.New("finality exact-paid coordinator authority identifier rejected")
	}
	poolValue, parseErr := strconv.ParseInt(
		coordinatorDefault(getenv("W2CPAY_FA_POOL_MAX_CONNECTIONS"), "4"), 10, 32,
	)
	if parseErr != nil || poolValue < 2 || poolValue > 8 {
		return result, errors.New("finality exact-paid coordinator pool size rejected")
	}
	result.poolMaxConnections = int32(poolValue)
	result.deliveryPollInterval, err = coordinatorDuration(
		getenv("W2CPAY_FA_DELIVERY_POLL_INTERVAL"), time.Second,
	)
	if err != nil {
		return result, err
	}
	result.deliveryTimeout, err = coordinatorDuration(
		getenv("W2CPAY_FA_DELIVERY_TIMEOUT"), 12*time.Second,
	)
	if err != nil {
		return result, err
	}
	result.deliveryLease, err = coordinatorDuration(
		getenv("W2CPAY_FA_DELIVERY_LEASE"), 30*time.Second,
	)
	if err != nil || result.deliveryLease < 15*time.Second ||
		result.deliveryTimeout >= result.deliveryLease {
		return result, errors.New("finality exact-paid coordinator delivery lease rejected")
	}
	result.deliveryRetryDelay, err = coordinatorDuration(
		getenv("W2CPAY_FA_DELIVERY_RETRY_DELAY"), 5*time.Second,
	)
	if err != nil || result.deliveryRetryDelay > result.deliveryLease {
		return result, errors.New("finality exact-paid coordinator delivery retry rejected")
	}
	result.dependencyTimeout, err = coordinatorDuration(
		getenv("W2CPAY_DEPENDENCY_TIMEOUT"), 10*time.Second,
	)
	if err != nil {
		return result, err
	}
	result.heartbeatInterval, err = coordinatorDuration(
		getenv("W2CPAY_HEARTBEAT_INTERVAL"), 15*time.Second,
	)
	if err != nil {
		return result, err
	}
	result.shutdownTimeout, err = coordinatorDuration(
		getenv("W2CPAY_SHUTDOWN_TIMEOUT"), 30*time.Second,
	)
	if err != nil {
		return result, err
	}
	result.heartbeatFile = coordinatorDefault(
		getenv("W2CPAY_HEARTBEAT_FILE"), heartbeat.DefaultPath,
	)
	return result, nil
}

func coordinatorDatabaseTarget(databaseURL string) (string, error) {
	parsed, err := url.Parse(databaseURL)
	if err != nil || parsed.Hostname() == "" || strings.TrimPrefix(parsed.Path, "/") == "" {
		return "", errors.New("invalid database target")
	}
	port := parsed.Port()
	if port == "" {
		port = "5432"
	}
	return strings.ToLower(parsed.Hostname()) + ":" + port + "/" +
		strings.TrimPrefix(parsed.Path, "/"), nil
}

func coordinatorSecretValue(
	getenv func(string) string,
	readFile func(string) ([]byte, error),
	name string,
) (string, error) {
	value := strings.TrimSpace(getenv(name))
	path := strings.TrimSpace(getenv(name + "_FILE"))
	if (value == "") == (path == "") {
		return "", fmt.Errorf("%s requires exactly one value or file", name)
	}
	if path == "" {
		return value, nil
	}
	raw, err := readFile(path)
	if err != nil || len(raw) == 0 || len(raw) > 65536 {
		return "", fmt.Errorf("%s file rejected", name)
	}
	value = strings.TrimSpace(string(raw))
	if value == "" || strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("%s file content rejected", name)
	}
	return value, nil
}

func coordinatorIdentifierOK(value string) bool {
	if len(value) < 3 || len(value) > 128 {
		return false
	}
	for index, character := range value {
		if character >= 'a' && character <= 'z' ||
			character >= '0' && character <= '9' ||
			index > 0 && strings.ContainsRune("._:-", character) {
			continue
		}
		return false
	}
	return true
}

func coordinatorDuration(value string, fallback time.Duration) (time.Duration, error) {
	parsed, err := time.ParseDuration(coordinatorDefault(value, fallback.String()))
	if err != nil || parsed < time.Second || parsed > 5*time.Minute {
		return 0, errors.New("finality exact-paid coordinator duration rejected")
	}
	return parsed, nil
}

func coordinatorDefault(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}
