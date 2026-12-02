package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	chainWatcherDrainPollInterval = 25 * time.Millisecond
	chainWatcherFailClosedTimeout = 2 * time.Second
	chainWatcherOperationTimeout  = 2 * time.Minute
)

var (
	// ErrInvalidChainWatcherQuiescence is returned when the migration runner or
	// caller cannot safely establish the chain Watcher maintenance boundary.
	ErrInvalidChainWatcherQuiescence = errors.New(
		"invalid chain watcher quiescence configuration",
	)

	// ErrChainWatcherQuiescence is deliberately generic. PostgreSQL driver
	// errors may contain connection metadata and must not cross this boundary.
	ErrChainWatcherQuiescence = errors.New(
		"chain watcher quiescence failed",
	)
)

type chainWatcherQuiescenceState struct {
	roleExists     bool
	loginDisabled  bool
	activeBackends int64
}

type chainWatcherQuiescenceStore interface {
	disableLogin(context.Context) error
	terminateBackends(context.Context) error
	readState(context.Context) (chainWatcherQuiescenceState, error)
}

type postgresChainWatcherQuiescenceStore struct {
	database *sql.DB
}

// QuiesceChainWatcher establishes a database-level maintenance fence for the
// chain Watcher only. It disables the dedicated LOGIN role, terminates every
// backend authenticated as that role, and proves that the role exists, remains
// NOLOGIN, and has no sessions.
//
// ALTER ROLE is deliberately executed outside an explicit transaction, so the
// NOLOGIN boundary is autocommitted and cannot be rolled back by a later
// verification failure. This operation never re-enables the role.
func (r *Runner) QuiesceChainWatcher(ctx context.Context) error {
	if r == nil ||
		r.database == nil ||
		ctx == nil ||
		ctx.Err() != nil {
		return ErrInvalidChainWatcherQuiescence
	}

	store := &postgresChainWatcherQuiescenceStore{database: r.database}
	return quiesceChainWatcher(ctx, store)
}

func quiesceChainWatcher(
	ctx context.Context,
	store chainWatcherQuiescenceStore,
) error {
	if ctx == nil || ctx.Err() != nil || store == nil {
		return ErrInvalidChainWatcherQuiescence
	}

	// Bound direct library callers as well as the migrate command. A shorter
	// caller deadline is preserved automatically by the derived context.
	operationCtx, cancel := context.WithTimeout(
		ctx,
		chainWatcherOperationTimeout,
	)
	defer cancel()

	if err := store.disableLogin(operationCtx); err != nil {
		enforceChainWatcherFailClosed(store)
		return chainWatcherQuiescenceError("disable runtime login")
	}

	state, err := store.readState(operationCtx)
	if err != nil {
		enforceChainWatcherFailClosed(store)
		return chainWatcherQuiescenceError("verify disabled runtime login")
	}
	if !state.roleExists {
		enforceChainWatcherFailClosed(store)
		return chainWatcherQuiescenceError("runtime login role is missing")
	}
	if !state.loginDisabled {
		enforceChainWatcherFailClosed(store)
		return chainWatcherQuiescenceError("runtime login remains enabled")
	}

	// Reissue termination while sessions drain. This handles a backend that was
	// concurrently disappearing during an earlier pg_stat_activity snapshot,
	// while NOLOGIN prevents a replacement session from being established.
	for {
		if err := store.terminateBackends(operationCtx); err != nil {
			enforceChainWatcherFailClosed(store)
			return chainWatcherQuiescenceError("terminate runtime backends")
		}

		state, err = store.readState(operationCtx)
		if err != nil {
			enforceChainWatcherFailClosed(store)
			return chainWatcherQuiescenceError("verify runtime backends")
		}
		if !state.roleExists {
			enforceChainWatcherFailClosed(store)
			return chainWatcherQuiescenceError("runtime login role disappeared")
		}
		if !state.loginDisabled {
			enforceChainWatcherFailClosed(store)
			return chainWatcherQuiescenceError("runtime login was re-enabled")
		}
		if state.activeBackends == 0 {
			return nil
		}
		if state.activeBackends < 0 {
			enforceChainWatcherFailClosed(store)
			return chainWatcherQuiescenceError("invalid runtime backend count")
		}

		if !waitForChainWatcherRetry(operationCtx) {
			enforceChainWatcherFailClosed(store)
			return chainWatcherQuiescenceError(
				"runtime backend drain timed out",
			)
		}
	}
}

// enforceChainWatcherFailClosed is a bounded best-effort safety path. It uses
// a fresh context because the triggering maintenance context may already be
// canceled. The original operation always remains failed, even if this path
// succeeds, so an update cannot continue through an uncertain boundary.
func enforceChainWatcherFailClosed(store chainWatcherQuiescenceStore) {
	if store == nil {
		return
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		chainWatcherFailClosedTimeout,
	)
	defer cancel()

	for {
		disableErr := store.disableLogin(ctx)
		terminateErr := store.terminateBackends(ctx)
		state, stateErr := store.readState(ctx)

		if disableErr == nil &&
			terminateErr == nil &&
			stateErr == nil &&
			state.roleExists &&
			state.loginDisabled &&
			state.activeBackends == 0 {
			return
		}
		if stateErr == nil &&
			(!state.roleExists || state.activeBackends < 0) {
			return
		}
		if !waitForChainWatcherRetry(ctx) {
			return
		}
	}
}

func waitForChainWatcherRetry(ctx context.Context) bool {
	timer := time.NewTimer(chainWatcherDrainPollInterval)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func chainWatcherQuiescenceError(stage string) error {
	return fmt.Errorf("%w: %s", ErrChainWatcherQuiescence, stage)
}

func (store *postgresChainWatcherQuiescenceStore) disableLogin(
	ctx context.Context,
) error {
	if store == nil ||
		store.database == nil ||
		ctx == nil ||
		ctx.Err() != nil {
		return ErrInvalidChainWatcherQuiescence
	}

	// ExecContext is intentionally not associated with sql.Tx. PostgreSQL
	// therefore commits the role fence before the next maintenance step.
	if _, err := store.database.ExecContext(
		ctx,
		`ALTER ROLE w2cpay_watcher_login NOLOGIN`,
	); err != nil {
		return ErrChainWatcherQuiescence
	}
	return nil
}

func (store *postgresChainWatcherQuiescenceStore) terminateBackends(
	ctx context.Context,
) error {
	if store == nil ||
		store.database == nil ||
		ctx == nil ||
		ctx.Err() != nil {
		return ErrInvalidChainWatcherQuiescence
	}

	var allSignalsSent bool
	if err := store.database.QueryRowContext(ctx, `
		SELECT COALESCE(
			bool_and(pg_catalog.pg_terminate_backend(activity.pid)),
			true
		)
		FROM pg_catalog.pg_stat_activity AS activity
		WHERE activity.usename = 'w2cpay_watcher_login'
	`).Scan(&allSignalsSent); err != nil || !allSignalsSent {
		return ErrChainWatcherQuiescence
	}
	return nil
}

func (store *postgresChainWatcherQuiescenceStore) readState(
	ctx context.Context,
) (chainWatcherQuiescenceState, error) {
	if store == nil ||
		store.database == nil ||
		ctx == nil ||
		ctx.Err() != nil {
		return chainWatcherQuiescenceState{},
			ErrInvalidChainWatcherQuiescence
	}

	var state chainWatcherQuiescenceState
	if err := store.database.QueryRowContext(ctx, `
		SELECT
			COUNT(*) = 1 AS role_exists,
			(
				COUNT(*) = 1
				AND COALESCE(bool_and(NOT role.rolcanlogin), false)
			) AS login_disabled,
			(
				SELECT COUNT(*)::bigint
				FROM pg_catalog.pg_stat_activity AS activity
				WHERE activity.usename = 'w2cpay_watcher_login'
			) AS active_backends
		FROM pg_catalog.pg_roles AS role
		WHERE role.rolname = 'w2cpay_watcher_login'
	`).Scan(
		&state.roleExists,
		&state.loginDisabled,
		&state.activeBackends,
	); err != nil {
		return chainWatcherQuiescenceState{}, ErrChainWatcherQuiescence
	}
	return state, nil
}
