package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/postgres"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("command failed")
		os.Exit(1)
	}
}

func run(arguments []string) error {
	if len(arguments) == 0 {
		return errors.New(
			"usage: w2cpayctl <init-admin|enroll-initial-admin-totp> [options]",
		)
	}
	switch arguments[0] {
	case "init-admin":
		return runInitAdmin(arguments[1:])
	case "enroll-initial-admin-totp":
		return runEnrollInitialAdminTOTP(arguments[1:])
	default:
		return fmt.Errorf("unknown command %q", arguments[0])
	}
}

func runInitAdmin(arguments []string) error {
	flags := flag.NewFlagSet("init-admin", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	username := flags.String("username", os.Getenv("W2CPAY_ADMIN_USERNAME"), "administrator username")
	email := flags.String("email", os.Getenv("W2CPAY_ADMIN_EMAIL"), "administrator email")
	passwordFile := flags.String("password-file", os.Getenv("W2CPAY_ADMIN_PASSWORD_FILE"), "file containing the initial password")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("init-admin does not accept positional arguments")
	}
	password, err := readPasswordFile(*passwordFile)
	if err != nil {
		return err
	}
	defer wipe(password)

	cfg, err := config.Load(config.ComponentCLI)
	if err != nil {
		return err
	}
	defer cfg.WipeSecrets()
	logger := logging.New(os.Stdout, cfg.LogLevel, cfg.Component, cfg.Environment)
	ctx, stop := processruntime.SignalContext(context.Background())
	defer stop()

	databaseConfig := bootstrapDatabaseConfig(cfg.Database)
	databaseConfig.ApplicationName = "w2cpayctl/init-admin"
	connectCtx, cancel := context.WithTimeout(ctx, cfg.DependencyTimeout)
	pool, err := postgres.Open(connectCtx, databaseConfig)
	cancel()
	if err != nil {
		return err
	}
	defer pool.Close()

	commandCtx, cancelCommand := context.WithTimeout(ctx, cfg.ShutdownTimeout)
	defer cancelCommand()
	adminID, err := auth.CreateInitialAdmin(commandCtx, pool, auth.InitialAdmin{
		Username: *username,
		Email:    *email,
		Password: password,
	})
	if err != nil {
		return err
	}
	logger.Info("initial administrator created",
		slog.String("channel", "audit"),
		slog.String("user_id", adminID),
		slog.Bool("mfa_enabled", false),
		slog.String("next_action", "enroll and verify TOTP before production use"),
	)
	return nil
}

const (
	initialAdminTOTPEnrollmentLifetime  = 5 * time.Minute
	initialAdminTOTPMaximumCodeAttempts = 5
)

func runEnrollInitialAdminTOTP(arguments []string) error {
	if len(arguments) != 0 {
		return errors.New(
			"enroll-initial-admin-totp does not accept arguments",
		)
	}
	if err := hardenEnrollmentProcess(); err != nil {
		return err
	}

	cfg, err := config.Load(config.ComponentCLI)
	if err != nil {
		return err
	}
	defer cfg.WipeSecrets()

	terminal, err := openEnrollmentTerminal()
	if err != nil {
		return err
	}
	defer terminal.Close()

	signalContext, stop := processruntime.SignalContext(context.Background())
	defer stop()
	enrollmentContext, cancelEnrollment := context.WithTimeout(
		signalContext,
		initialAdminTOTPEnrollmentLifetime,
	)
	defer cancelEnrollment()

	var clearOnce sync.Once
	clearProvisioningSecret := func() {
		clearOnce.Do(terminal.clearProvisioningSecret)
	}
	defer clearProvisioningSecret()

	databaseConfig := bootstrapDatabaseConfig(cfg.Database)
	databaseConfig.ApplicationName = "w2cpayctl/enroll-initial-admin-totp"
	connectContext, cancelConnect := context.WithTimeout(
		enrollmentContext,
		cfg.DependencyTimeout,
	)
	pool, err := postgres.Open(connectContext, databaseConfig)
	cancelConnect()
	if err != nil {
		return err
	}
	defer pool.Close()

	service, err := auth.NewPostgresInitialAdminTOTPEnrollmentService(
		pool,
		cfg.Secrets.ConfigEncryptionKey,
		cfg.MFA.ActiveSecretKeyVersion,
		auth.DefaultInitialAdminTOTPEnrollmentOptions(),
	)
	if err != nil {
		return err
	}
	defer service.Close()

	preparation, err := service.Prepare(enrollmentContext)
	if err != nil {
		if errors.Is(err, auth.ErrInitialAdminTOTPAlreadyActivated) {
			clearProvisioningSecret()
			_ = terminal.writef(
				"Initial administrator TOTP is already active; no changes were made.\n",
			)
			return nil
		}
		return err
	}
	defer preparation.Close()

	if err := terminal.confirmTarget(
		enrollmentContext,
		preparation.Email,
	); err != nil {
		return err
	}
	encodedSecret, err := auth.EncodeTOTPSecret(preparation.Secret)
	if err != nil {
		return err
	}
	if err := terminal.showProvisioningSecret(
		preparation.Email,
		encodedSecret,
	); err != nil {
		return err
	}

	for attempt := 1; attempt <= initialAdminTOTPMaximumCodeAttempts; attempt++ {
		code, readErr := terminal.readHiddenLine(
			enrollmentContext,
			"Enter the current 6-digit authenticator code: ",
		)
		if readErr != nil {
			wipe(code)
			return readErr
		}
		activation, activationErr := service.Activate(
			enrollmentContext,
			preparation,
			string(code),
		)
		wipe(code)
		if activationErr == nil {
			clearProvisioningSecret()
			return terminal.writef(
				"Initial administrator TOTP activated at %s. "+
					"All prior administrator sessions were revoked; sign in again.\n",
				activation.ActivatedAt.UTC().Format(time.RFC3339),
			)
		}
		if !errors.Is(
			activationErr,
			auth.ErrInitialAdminTOTPInvalidCode,
		) {
			return activationErr
		}
		remaining := initialAdminTOTPMaximumCodeAttempts - attempt
		if remaining == 0 {
			return errors.New(
				"initial administrator TOTP verification attempts exhausted",
			)
		}
		if err := terminal.writef(
			"Code rejected; %d attempt(s) remain.\n",
			remaining,
		); err != nil {
			return err
		}
	}

	return errors.New("initial administrator TOTP enrollment failed")
}

func bootstrapDatabaseConfig(database config.DatabaseConfig) config.DatabaseConfig {
	// The bootstrap principal is deliberately limited to one database
	// connection. A one-shot CLI must not inherit the long-lived service pool
	// defaults or attempt to keep idle privileged connections open.
	database.MinConnections = 0
	database.MaxConnections = 1
	return database
}

func readPasswordFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("--password-file or W2CPAY_ADMIN_PASSWORD_FILE is required")
	}
	clean := filepath.Clean(path)
	info, err := os.Stat(clean)
	if err != nil {
		return nil, fmt.Errorf("stat password file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("password file must be a regular file")
	}
	if info.Size() > 64<<10 {
		return nil, errors.New("password file exceeds 64 KiB")
	}
	value, err := os.ReadFile(clean)
	if err != nil {
		return nil, fmt.Errorf("read password file: %w", err)
	}
	for len(value) > 0 && (value[len(value)-1] == '\n' || value[len(value)-1] == '\r') {
		value = value[:len(value)-1]
	}
	if len(value) == 0 {
		return nil, errors.New("password file is empty")
	}
	return value, nil
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
