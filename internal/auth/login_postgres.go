package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalidAdminLoginStoreConfig = errors.New("invalid administrator login store configuration")
	ErrAdminLoginStoreUnavailable   = errors.New("administrator login store unavailable")
)

type adminLoginRowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PostgresAdminLoginStore is the only Go adapter allowed to retrieve a
// password hash. Its SQL calls the narrow functions installed by migration
// 000009; the runtime role has no direct password_hash read or user write ACL.
type PostgresAdminLoginStore struct {
	queryer adminLoginRowQuerier
}

func NewPostgresAdminLoginStore(
	pool *pgxpool.Pool,
) (*PostgresAdminLoginStore, error) {
	if pool == nil {
		return nil, ErrInvalidAdminLoginStoreConfig
	}
	return newPostgresAdminLoginStore(pool)
}

func newPostgresAdminLoginStore(
	queryer adminLoginRowQuerier,
) (*PostgresAdminLoginStore, error) {
	if queryer == nil {
		return nil, ErrInvalidAdminLoginStoreConfig
	}
	return &PostgresAdminLoginStore{queryer: queryer}, nil
}

func (store *PostgresAdminLoginStore) LookupAdminLoginCredential(
	ctx context.Context,
	normalizedIdentifier string,
) (AdminLoginCredential, error) {
	if store == nil || store.queryer == nil || ctx == nil || ctx.Err() != nil {
		return AdminLoginCredential{}, ErrAdminLoginStoreUnavailable
	}

	var credential AdminLoginCredential
	if err := store.queryer.QueryRow(ctx, `
		SELECT
			c.result_status,
			COALESCE(c.result_user_id::text, ''),
			COALESCE(c.result_password_hash, ''),
			COALESCE(c.result_two_factor_enabled, false),
			COALESCE(c.result_credential_version, 0)
		FROM auth.lookup_admin_login_credential($1::text) AS c
	`, normalizedIdentifier).Scan(
		&credential.Status,
		&credential.UserID,
		&credential.PasswordHash,
		&credential.TwoFactorEnabled,
		&credential.CredentialVersion,
	); err != nil {
		return AdminLoginCredential{}, fmt.Errorf(
			"%w: lookup credential",
			ErrAdminLoginStoreUnavailable,
		)
	}
	if !validAdminLoginCredential(credential) {
		return AdminLoginCredential{}, fmt.Errorf(
			"%w: invalid credential result",
			ErrAdminLoginStoreUnavailable,
		)
	}
	return credential, nil
}

func (store *PostgresAdminLoginStore) RecordAdminLoginFailure(
	ctx context.Context,
	normalizedIdentifier string,
	requestIP netip.Addr,
) (AdminLoginFailureResult, error) {
	if store == nil || store.queryer == nil || ctx == nil || ctx.Err() != nil {
		return AdminLoginFailureResult{}, ErrAdminLoginStoreUnavailable
	}
	normalizedIP := requestIP.Unmap()
	if !normalizedIP.IsValid() {
		return AdminLoginFailureResult{}, ErrAdminLoginStoreUnavailable
	}

	var (
		result      AdminLoginFailureResult
		hasLock     bool
		lockedUntil time.Time
	)
	if err := store.queryer.QueryRow(ctx, `
		SELECT
			f.result_status,
			COALESCE(f.result_failed_login_count, 0),
			f.result_locked_until IS NOT NULL,
			COALESCE(f.result_locked_until, 'epoch'::timestamptz)
		FROM auth.record_admin_login_failure($1::text, $2::inet) AS f
	`, normalizedIdentifier, normalizedIP.String()).Scan(
		&result.Status,
		&result.FailedLoginCount,
		&hasLock,
		&lockedUntil,
	); err != nil {
		return AdminLoginFailureResult{}, fmt.Errorf(
			"%w: record login failure",
			ErrAdminLoginStoreUnavailable,
		)
	}
	if hasLock {
		normalizedLock := lockedUntil.UTC()
		result.LockedUntil = &normalizedLock
	}
	if !validAdminLoginFailureResult(result) {
		return AdminLoginFailureResult{}, fmt.Errorf(
			"%w: invalid login failure result",
			ErrAdminLoginStoreUnavailable,
		)
	}
	return result, nil
}

func (store *PostgresAdminLoginStore) RecordAdminLoginSuccess(
	ctx context.Context,
	userID string,
	credentialVersion int64,
	requestIP netip.Addr,
) (AdminLoginSuccessResult, error) {
	if store == nil || store.queryer == nil || ctx == nil || ctx.Err() != nil ||
		!isCanonicalUUIDv7(userID) || credentialVersion < 1 {
		return AdminLoginSuccessResult{}, ErrAdminLoginStoreUnavailable
	}
	normalizedIP := requestIP.Unmap()
	if !normalizedIP.IsValid() {
		return AdminLoginSuccessResult{}, ErrAdminLoginStoreUnavailable
	}

	var result AdminLoginSuccessResult
	if err := store.queryer.QueryRow(ctx, `
		SELECT
			s.result_status,
			COALESCE(s.result_user_id::text, '')
		FROM auth.record_admin_login_success($1::uuid, $2::bigint, $3::inet) AS s
	`, userID, credentialVersion, normalizedIP.String()).Scan(
		&result.Status,
		&result.UserID,
	); err != nil {
		return AdminLoginSuccessResult{}, fmt.Errorf(
			"%w: record login success",
			ErrAdminLoginStoreUnavailable,
		)
	}
	if !validAdminLoginSuccessResult(result, userID) {
		return AdminLoginSuccessResult{}, fmt.Errorf(
			"%w: invalid login success result",
			ErrAdminLoginStoreUnavailable,
		)
	}
	return result, nil
}
