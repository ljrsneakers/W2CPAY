package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/logging"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/migration"
	processruntime "github.com/w2cpay/w2c-crypto-pay/internal/platform/runtime"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("migration failed")
		os.Exit(1)
	}
}

func run(arguments []string) error {
	command, err := parseMigrationCommand(arguments, os.Getenv)
	if err != nil {
		return err
	}
	cfg, err := config.Load(config.ComponentMigrate)
	if err != nil {
		return err
	}
	logger := logging.New(os.Stdout, cfg.LogLevel, cfg.Component, cfg.Environment)
	ctx, stop := processruntime.SignalContext(context.Background())
	defer stop()

	connectCtx, cancel := context.WithTimeout(ctx, cfg.DependencyTimeout)
	runner, err := migration.Open(connectCtx, cfg.Database.URL, cfg.MigrationsDir)
	cancel()
	if err != nil {
		return err
	}
	defer func() {
		if err := runner.Close(); err != nil {
			logger.Error("close migration runner")
		}
	}()

	switch command.name {
	case "up-to":
		if err := runner.UpTo(command.target); err != nil {
			return err
		}
		logger.Info("bounded migrations applied", slog.Uint64("target_version", uint64(command.target)))
		return nil
	case "candidate-up-to":
		if err := runner.UpToCandidateContext(
			ctx,
			command.target,
			command.approvedTarget,
		); err != nil {
			return err
		}
		logger.Warn(
			"candidate migrations applied",
			slog.Uint64("target_version", uint64(command.target)),
		)
		return nil
	case "version":
		version, dirty, err := runner.Version()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"version": version,
			"dirty":   dirty,
		})
	case "lease-version":
		return runner.HoldReleaseSchemaLease(
			ctx,
			command.target,
			func() error {
				_, err := fmt.Fprintf(
					os.Stdout,
					"{\"dirty\":false,\"lease\":true,\"version\":%d}\n",
					command.target,
				)
				return err
			},
		)
	case "quiesce-admin-auth":
		if err := runAdminAuthQuiescence(
			ctx,
			cfg.ShutdownTimeout,
			runner,
		); err != nil {
			return err
		}
		logger.Warn("administrator authentication database access quiesced")
		return nil
	case "quiesce-chain-watcher":
		if err := runChainWatcherQuiescence(
			ctx,
			cfg.ShutdownTimeout,
			runner,
		); err != nil {
			return err
		}
		logger.Warn("chain Watcher database access quiesced")
		return nil
	case "down":
		if err := runner.Down(command.steps); err != nil {
			return err
		}
		logger.Warn("migrations rolled back", slog.Int("steps", command.steps))
		return nil
	default:
		return fmt.Errorf("unknown parsed migration command %q", command.name)
	}
}

type migrationCommand struct {
	name           string
	target         uint
	approvedTarget uint
	steps          int
}

func parseMigrationCommand(
	arguments []string,
	getenv func(string) string,
) (migrationCommand, error) {
	if getenv == nil {
		return migrationCommand{}, errors.New("environment reader is required")
	}
	if len(arguments) == 0 {
		return migrationCommand{}, errors.New(
			"usage: migrate <up-to VERSION|candidate-up-to VERSION|version|lease-version VERSION|quiesce-admin-auth|" +
				"quiesce-chain-watcher|down STEPS>",
		)
	}

	switch arguments[0] {
	case "up-to":
		if len(arguments) != 2 {
			return migrationCommand{}, errors.New("usage: migrate up-to VERSION")
		}
		target, err := parseMigrationTarget(arguments[1])
		if err != nil {
			return migrationCommand{}, err
		}
		if target > migration.ReleaseSchemaMax {
			return migrationCommand{}, fmt.Errorf(
				"VERSION exceeds release-approved schema v%d",
				migration.ReleaseSchemaMax,
			)
		}
		return migrationCommand{name: "up-to", target: target}, nil
	case "candidate-up-to":
		if len(arguments) != 2 {
			return migrationCommand{}, errors.New(
				"usage: migrate candidate-up-to VERSION",
			)
		}
		target, err := parseMigrationTarget(arguments[1])
		if err != nil {
			return migrationCommand{}, err
		}
		if target <= migration.ReleaseSchemaMax {
			return migrationCommand{}, fmt.Errorf(
				"candidate VERSION must exceed release schema v%d",
				migration.ReleaseSchemaMax,
			)
		}
		if !migration.IsCompiledCandidateTarget(target) {
			return migrationCommand{}, fmt.Errorf(
				"candidate VERSION has no compiled target-specific preflight",
			)
		}
		if getenv("W2CPAY_ALLOW_CANDIDATE_MIGRATION") != "true" {
			return migrationCommand{}, errors.New(
				"candidate migration is disabled; set " +
					"W2CPAY_ALLOW_CANDIDATE_MIGRATION=true after approval",
			)
		}
		approvedTarget, err := parseMigrationTarget(
			getenv("W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET"),
		)
		if err != nil || approvedTarget != target {
			return migrationCommand{}, fmt.Errorf(
				"W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET must exactly equal requested VERSION",
			)
		}
		return migrationCommand{
			name:           "candidate-up-to",
			target:         target,
			approvedTarget: approvedTarget,
		}, nil
	case "version", "quiesce-admin-auth", "quiesce-chain-watcher":
		if len(arguments) != 1 {
			return migrationCommand{}, fmt.Errorf("usage: migrate %s", arguments[0])
		}
		return migrationCommand{name: arguments[0]}, nil
	case "lease-version":
		if len(arguments) != 2 {
			return migrationCommand{}, errors.New(
				"usage: migrate lease-version VERSION",
			)
		}
		target, err := parseMigrationTarget(arguments[1])
		if err != nil {
			return migrationCommand{}, err
		}
		if target != migration.ReleaseSchemaMax {
			return migrationCommand{}, fmt.Errorf(
				"lease VERSION must exactly equal release schema v%d",
				migration.ReleaseSchemaMax,
			)
		}
		return migrationCommand{name: "lease-version", target: target}, nil
	case "down":
		if len(arguments) != 2 {
			return migrationCommand{}, errors.New("usage: migrate down STEPS")
		}
		steps, err := strconv.Atoi(arguments[1])
		if err != nil || steps < 1 {
			return migrationCommand{}, fmt.Errorf("STEPS must be a positive integer")
		}
		if getenv("W2CPAY_ALLOW_MIGRATION_DOWN") != "true" {
			return migrationCommand{}, errors.New(
				"migration rollback is disabled; set W2CPAY_ALLOW_MIGRATION_DOWN=true for an approved rollback",
			)
		}
		return migrationCommand{name: "down", steps: steps}, nil
	default:
		return migrationCommand{}, fmt.Errorf("unknown migration command %q", arguments[0])
	}
}

func parseMigrationTarget(raw string) (uint, error) {
	if raw == "" || raw[0] == '0' {
		return 0, fmt.Errorf("VERSION must be a positive 31-bit integer")
	}
	for _, character := range raw {
		if character < '0' || character > '9' {
			return 0, fmt.Errorf("VERSION must be a positive 31-bit integer")
		}
	}
	target, err := strconv.ParseUint(raw, 10, 31)
	if err != nil || target == 0 {
		return 0, fmt.Errorf("VERSION must be a positive 31-bit integer")
	}
	return uint(target), nil
}

type adminAuthQuiescenceRunner interface {
	QuiesceAdminAuth(context.Context) error
}

func runAdminAuthQuiescence(
	ctx context.Context,
	timeout time.Duration,
	runner adminAuthQuiescenceRunner,
) error {
	if ctx == nil ||
		ctx.Err() != nil ||
		timeout < time.Second ||
		timeout > 2*time.Minute ||
		runner == nil {
		return migration.ErrInvalidAdminAuthQuiescence
	}

	quiesceCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return runner.QuiesceAdminAuth(quiesceCtx)
}

type chainWatcherQuiescenceRunner interface {
	QuiesceChainWatcher(context.Context) error
}

func runChainWatcherQuiescence(
	ctx context.Context,
	timeout time.Duration,
	runner chainWatcherQuiescenceRunner,
) error {
	if ctx == nil ||
		ctx.Err() != nil ||
		timeout < time.Second ||
		timeout > 2*time.Minute ||
		runner == nil {
		return migration.ErrInvalidChainWatcherQuiescence
	}

	quiesceCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return runner.QuiesceChainWatcher(quiesceCtx)
}
