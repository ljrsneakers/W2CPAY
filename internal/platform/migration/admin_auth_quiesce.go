package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	adminAuthDrainPollInterval = 25 * time.Millisecond
	adminAuthFailClosedTimeout = 2 * time.Second
)

var (
	// ErrInvalidAdminAuthQuiescence is returned when the migration runner or
	// caller context cannot safely execute the maintenance boundary.
	ErrInvalidAdminAuthQuiescence = errors.New(
		"invalid administrator authentication quiescence configuration",
	)

	// ErrAdminAuthQuiescence is deliberately generic. Database driver errors
	// can contain connection metadata, so this boundary never propagates them.
	ErrAdminAuthQuiescence = errors.New(
		"administrator authentication quiescence failed",
	)
)

type adminAuthLoginRole uint8

const (
	adminAuthAPILoginRole adminAuthLoginRole = iota + 1
	adminAuthAuthLoginRole
)

var adminAuthLoginRoles = [...]adminAuthLoginRole{
	adminAuthAPILoginRole,
	adminAuthAuthLoginRole,
}

type adminAuthQuiescenceState struct {
	rolesDisabled  bool
	activeBackends int64
}

type adminAuthQuiescenceStore interface {
	disableLogin(context.Context, adminAuthLoginRole) error
	terminateBackends(context.Context) error
	readState(context.Context) (adminAuthQuiescenceState, error)
}

type postgresAdminAuthQuiescenceStore struct {
	database *sql.DB
}

// QuiesceAdminAuth disables both administrator-facing runtime LOGIN roles,
// terminates their existing PostgreSQL backends, and proves that no such
// backend remains. Each role change is a separate autocommitted statement so a
// later failure can never roll back an already-established NOLOGIN boundary.
//
// This operation never re-enables either role. Runtime principal provisioning
// is a separate, explicitly ordered maintenance step.
func (r *Runner) QuiesceAdminAuth(ctx context.Context) error {
	if r == nil ||
		r.database == nil ||
		ctx == nil ||
		ctx.Err() != nil {
		return ErrInvalidAdminAuthQuiescence
	}

	store := &postgresAdminAuthQuiescenceStore{database: r.database}
	return quiesceAdminAuth(ctx, store)
}

func quiesceAdminAuth(
	ctx context.Context,
	store adminAuthQuiescenceStore,
) error {
	if ctx == nil || ctx.Err() != nil || store == nil {
		return ErrInvalidAdminAuthQuiescence
	}

	for _, role := range adminAuthLoginRoles {
		if err := store.disableLogin(ctx, role); err != nil {
			enforceAdminAuthFailClosed(store)
			return adminAuthQuiescenceError("disable runtime login")
		}
	}

	state, err := store.readState(ctx)
	if err != nil || !state.rolesDisabled {
		enforceAdminAuthFailClosed(store)
		return adminAuthQuiescenceError("verify disabled runtime logins")
	}

	if err := store.terminateBackends(ctx); err != nil {
		enforceAdminAuthFailClosed(store)
		return adminAuthQuiescenceError("terminate runtime backends")
	}

	for {
		state, err = store.readState(ctx)
		if err != nil {
			enforceAdminAuthFailClosed(store)
			return adminAuthQuiescenceError("verify runtime backends")
		}
		if !state.rolesDisabled {
			enforceAdminAuthFailClosed(store)
			return adminAuthQuiescenceError("runtime login was re-enabled")
		}
		if state.activeBackends == 0 {
			return nil
		}
		if state.activeBackends < 0 {
			enforceAdminAuthFailClosed(store)
			return adminAuthQuiescenceError("invalid runtime backend count")
		}

		timer := time.NewTimer(adminAuthDrainPollInterval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			enforceAdminAuthFailClosed(store)
			return adminAuthQuiescenceError("runtime backend drain timed out")
		case <-timer.C:
		}
	}
}

// enforceAdminAuthFailClosed is a bounded best-effort safety path. It uses a
// fresh context because the triggering request may already be canceled. The
// original operation still returns an error even if this cleanup succeeds, so
// an update workflow cannot continue after an uncertain intermediate result.
func enforceAdminAuthFailClosed(store adminAuthQuiescenceStore) {
	if store == nil {
		return
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		adminAuthFailClosedTimeout,
	)
	defer cancel()

	for _, role := range adminAuthLoginRoles {
		_ = store.disableLogin(ctx, role)
	}
	_ = store.terminateBackends(ctx)

	for {
		state, err := store.readState(ctx)
		if err != nil ||
			(state.rolesDisabled && state.activeBackends == 0) {
			return
		}
		if state.activeBackends < 0 {
			return
		}

		timer := time.NewTimer(adminAuthDrainPollInterval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-timer.C:
			for _, role := range adminAuthLoginRoles {
				_ = store.disableLogin(ctx, role)
			}
			_ = store.terminateBackends(ctx)
		}
	}
}

func adminAuthQuiescenceError(stage string) error {
	return fmt.Errorf("%w: %s", ErrAdminAuthQuiescence, stage)
}

func (store *postgresAdminAuthQuiescenceStore) disableLogin(
	ctx context.Context,
	role adminAuthLoginRole,
) error {
	if store == nil ||
		store.database == nil ||
		ctx == nil ||
		ctx.Err() != nil {
		return ErrInvalidAdminAuthQuiescence
	}

	var statement string
	switch role {
	case adminAuthAPILoginRole:
		statement = `ALTER ROLE w2cpay_api_login NOLOGIN`
	case adminAuthAuthLoginRole:
		statement = `ALTER ROLE w2cpay_auth_login NOLOGIN`
	default:
		return ErrInvalidAdminAuthQuiescence
	}

	// ExecContext runs outside an explicit transaction. Each ALTER ROLE is
	// therefore committed independently before the next maintenance step.
	if _, err := store.database.ExecContext(ctx, statement); err != nil {
		return ErrAdminAuthQuiescence
	}
	return nil
}

func (store *postgresAdminAuthQuiescenceStore) terminateBackends(
	ctx context.Context,
) error {
	if store == nil ||
		store.database == nil ||
		ctx == nil ||
		ctx.Err() != nil {
		return ErrInvalidAdminAuthQuiescence
	}

	var allSignalsSent bool
	if err := store.database.QueryRowContext(ctx, `
		SELECT COALESCE(
			bool_and(pg_catalog.pg_terminate_backend(activity.pid)),
			true
		)
		FROM pg_catalog.pg_stat_activity AS activity
		WHERE activity.usename IN (
			'w2cpay_api_login',
			'w2cpay_auth_login'
		)
		  AND activity.pid <> pg_catalog.pg_backend_pid()
	`).Scan(&allSignalsSent); err != nil || !allSignalsSent {
		return ErrAdminAuthQuiescence
	}
	return nil
}

func (store *postgresAdminAuthQuiescenceStore) readState(
	ctx context.Context,
) (adminAuthQuiescenceState, error) {
	if store == nil ||
		store.database == nil ||
		ctx == nil ||
		ctx.Err() != nil {
		return adminAuthQuiescenceState{}, ErrInvalidAdminAuthQuiescence
	}

	var state adminAuthQuiescenceState
	if err := store.database.QueryRowContext(ctx, `
		SELECT
			(
				COUNT(*) = 2
				AND COALESCE(bool_and(NOT role.rolcanlogin), false)
			) AS roles_disabled,
			(
				SELECT COUNT(*)::bigint
				FROM pg_catalog.pg_stat_activity AS activity
				WHERE activity.usename IN (
					'w2cpay_api_login',
					'w2cpay_auth_login'
				)
				  AND activity.pid <> pg_catalog.pg_backend_pid()
			) AS active_backends
		FROM pg_catalog.pg_roles AS role
		WHERE role.rolname IN (
			'w2cpay_api_login',
			'w2cpay_auth_login'
		)
	`).Scan(
		&state.rolesDisabled,
		&state.activeBackends,
	); err != nil {
		return adminAuthQuiescenceState{}, ErrAdminAuthQuiescence
	}
	return state, nil
}
