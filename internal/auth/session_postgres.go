package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalidAdminSessionStoreConfig = errors.New("invalid administrator session store configuration")
	ErrInvalidAdminSessionCommand     = errors.New("invalid administrator session command")
	ErrAdminSessionStoreUnavailable   = errors.New("administrator session store unavailable")
	ErrAdminSessionStoreProtocol      = errors.New("administrator session store protocol violation")
	ErrAdminSessionNotActive          = errors.New("administrator session is not active")
)

const (
	AdminSessionCreateCreated              = "CREATED"
	AdminSessionCreateInvalid              = "INVALID_INPUT"
	AdminSessionCreateUserInactive         = "USER_NOT_ACTIVE"
	AdminSessionCreateMFARequired          = "MFA_REQUIRED"
	AdminSessionCreateConflict             = "CONFLICT"
	AdminSessionCreateStale                = "STALE_CREDENTIAL"
	AdminSessionCreateChallengeNotFound    = "CHALLENGE_NOT_FOUND"
	AdminSessionCreateBindingMismatch      = "BINDING_MISMATCH"
	AdminSessionCreateChallengeNotConsumed = "CHALLENGE_NOT_CONSUMED"
	AdminSessionCreateChallengeTooOld      = "CHALLENGE_TOO_OLD"

	AdminSessionRotateRotated           = "ROTATED"
	AdminSessionRotateReuseDetected     = "REUSE_DETECTED"
	AdminSessionRotateTokenNotFound     = "TOKEN_NOT_FOUND"
	AdminSessionRotateScopeMismatch     = "SCOPE_MISMATCH"
	AdminSessionRotateCompromised       = "SESSION_COMPROMISED"
	AdminSessionRotateRevoked           = "SESSION_REVOKED"
	AdminSessionRotateSessionExpired    = "SESSION_EXPIRED"
	AdminSessionRotateUserInactive      = "USER_NOT_ACTIVE"
	AdminSessionRotateTokenRevoked      = "TOKEN_REVOKED"
	AdminSessionRotateTokenExpired      = "TOKEN_EXPIRED"
	AdminSessionRotateTokenInvalidState = "TOKEN_INVALID_STATE"
	AdminSessionRotateInvalid           = "INVALID_INPUT"
	AdminSessionRotateConflict          = "CONFLICT"

	AdminSessionRevokeRevoked             = "REVOKED"
	AdminSessionRevokeAlreadyRevoked      = "ALREADY_REVOKED"
	AdminSessionRevokeAlreadyCompromised  = "ALREADY_COMPROMISED"
	AdminSessionRevokeExpired             = "SESSION_EXPIRED"
	AdminSessionRevokeUserInactiveRevoked = "USER_NOT_ACTIVE_REVOKED"
	AdminSessionRevokeNotFound            = "SESSION_NOT_FOUND"
	AdminSessionRevokeScopeMismatch       = "SCOPE_MISMATCH"
	AdminSessionRevokeInvalid             = "INVALID_INPUT"
	AdminSessionRevokeTokenNotFound       = "TOKEN_NOT_FOUND"
	AdminSessionRevokeTokenInvalidState   = "TOKEN_INVALID_STATE"
)

type adminSessionRowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type PostgresAdminSessionStore struct {
	queryer adminSessionRowQuerier
}

func NewPostgresAdminSessionStore(
	pool *pgxpool.Pool,
) (*PostgresAdminSessionStore, error) {
	if pool == nil {
		return nil, ErrInvalidAdminSessionStoreConfig
	}
	return newPostgresAdminSessionStore(pool)
}

func newPostgresAdminSessionStore(
	queryer adminSessionRowQuerier,
) (*PostgresAdminSessionStore, error) {
	if queryer == nil {
		return nil, ErrInvalidAdminSessionStoreConfig
	}
	return &PostgresAdminSessionStore{queryer: queryer}, nil
}

type CreateAdminSessionInput struct {
	UserID                string
	CredentialVersion     int64
	ChallengeID           string
	SessionID             string
	FamilyID              string
	RefreshTokenID        string
	RefreshTokenHash      [32]byte
	RequestIP             netip.Addr
	DeviceFingerprintHash []byte
	UserAgentHash         [32]byte
	MFASatisfiedAt        time.Time
	SessionExpiresAt      time.Time
	RefreshExpiresAt      time.Time
}

type AdminSessionCommandResult struct {
	Status         string
	SessionID      string
	RefreshTokenID string
}

func (store *PostgresAdminSessionStore) Create(
	ctx context.Context,
	input CreateAdminSessionInput,
) (AdminSessionCommandResult, error) {
	if store == nil || store.queryer == nil || ctx == nil || ctx.Err() != nil {
		return AdminSessionCommandResult{}, ErrAdminSessionStoreUnavailable
	}
	if !validCreateAdminSessionInput(input) {
		return AdminSessionCommandResult{}, ErrInvalidAdminSessionCommand
	}
	requestIP := input.RequestIP.Unmap()
	deviceHash := input.DeviceFingerprintHash
	if len(deviceHash) == 0 {
		deviceHash = nil
	}

	var result AdminSessionCommandResult
	if err := store.queryer.QueryRow(ctx, `
		SELECT
			c.result_status,
			COALESCE(c.result_session_id::text, ''),
			COALESCE(c.result_refresh_token_id::text, '')
		FROM auth.create_admin_auth_session(
			$1::uuid, $2::bigint, $3::uuid, $4::uuid, $5::uuid,
			$6::uuid, $7::bytea, $8::inet, $9::bytea, $10::bytea,
			$11::timestamptz, $12::timestamptz, $13::timestamptz
		) AS c
	`,
		input.UserID,
		input.CredentialVersion,
		input.ChallengeID,
		input.SessionID,
		input.FamilyID,
		input.RefreshTokenID,
		input.RefreshTokenHash[:],
		requestIP.String(),
		deviceHash,
		input.UserAgentHash[:],
		input.MFASatisfiedAt.UTC(),
		input.SessionExpiresAt.UTC(),
		input.RefreshExpiresAt.UTC(),
	).Scan(
		&result.Status,
		&result.SessionID,
		&result.RefreshTokenID,
	); err != nil {
		return AdminSessionCommandResult{}, fmt.Errorf(
			"%w: create session",
			ErrAdminSessionStoreUnavailable,
		)
	}
	if !validCreateAdminSessionResult(result, input) {
		return AdminSessionCommandResult{}, fmt.Errorf(
			"%w: invalid create-session result",
			ErrAdminSessionStoreUnavailable,
		)
	}
	return result, nil
}

type RotateAdminRefreshInput struct {
	SessionID           string
	FamilyID            string
	PresentedTokenHash  [32]byte
	NewRefreshTokenID   string
	NewRefreshTokenHash [32]byte
	NewRefreshExpiresAt time.Time
	RequestIP           netip.Addr
	UserAgentHash       [32]byte
}

func (store *PostgresAdminSessionStore) RotateRefresh(
	ctx context.Context,
	input RotateAdminRefreshInput,
) (AdminSessionCommandResult, error) {
	if store == nil || store.queryer == nil || ctx == nil || ctx.Err() != nil {
		return AdminSessionCommandResult{}, ErrAdminSessionStoreUnavailable
	}
	if !validRotateAdminRefreshInput(input) {
		return AdminSessionCommandResult{}, ErrInvalidAdminSessionCommand
	}

	var result AdminSessionCommandResult
	if err := store.queryer.QueryRow(ctx, `
		SELECT
			r.result_status,
			COALESCE(r.result_session_id::text, ''),
			COALESCE(r.result_refresh_token_id::text, '')
		FROM auth.rotate_auth_refresh_token(
			$1::uuid, $2::uuid, $3::bytea, $4::uuid, $5::bytea,
			$6::timestamptz, $7::inet, $8::bytea
		) AS r
	`,
		input.SessionID,
		input.FamilyID,
		input.PresentedTokenHash[:],
		input.NewRefreshTokenID,
		input.NewRefreshTokenHash[:],
		input.NewRefreshExpiresAt.UTC(),
		input.RequestIP.Unmap().String(),
		input.UserAgentHash[:],
	).Scan(
		&result.Status,
		&result.SessionID,
		&result.RefreshTokenID,
	); err != nil {
		return AdminSessionCommandResult{}, fmt.Errorf(
			"%w: rotate refresh token",
			ErrAdminSessionStoreUnavailable,
		)
	}
	if !validRotateAdminSessionResult(result, input) {
		return AdminSessionCommandResult{}, fmt.Errorf(
			"%w: invalid refresh-rotation result",
			ErrAdminSessionStoreUnavailable,
		)
	}
	return result, nil
}

// RotateAdminRefreshByHashInput deliberately contains no caller-supplied
// session or family identifier. PostgreSQL resolves both from the presented
// digest and locks the aggregate before rotating it.
type RotateAdminRefreshByHashInput struct {
	PresentedTokenHash  [32]byte
	NewRefreshTokenID   string
	NewRefreshTokenHash [32]byte
	NewRefreshExpiresAt time.Time
	RequestIP           netip.Addr
	UserAgentHash       [32]byte
}

// AdminRefreshRotation is authoritative only when Status is ROTATED. Every
// rejection status carries no identity so a token oracle cannot disclose the
// session or user associated with a rejected carrier.
type AdminRefreshRotation struct {
	Status           string
	UserID           string
	SessionID        string
	FamilyID         string
	RefreshTokenID   string
	RefreshExpiresAt time.Time
}

// RotateRefreshByHash calls the HTTP-facing hash-only refresh boundary added
// by migration 000012. The dedicated Auth pool, not the ordinary API pool,
// must back this store in production.
func (store *PostgresAdminSessionStore) RotateRefreshByHash(
	ctx context.Context,
	input RotateAdminRefreshByHashInput,
) (AdminRefreshRotation, error) {
	if store == nil || store.queryer == nil || ctx == nil || ctx.Err() != nil {
		return AdminRefreshRotation{}, ErrAdminSessionStoreUnavailable
	}
	if !validRotateAdminRefreshByHashInput(input) {
		return AdminRefreshRotation{}, ErrInvalidAdminSessionCommand
	}

	var (
		result                 AdminRefreshRotation
		hasUserID              bool
		hasSessionID           bool
		hasFamilyID            bool
		hasRefreshTokenID      bool
		hasRefreshTokenExpires bool
	)
	if err := store.queryer.QueryRow(ctx, `
		SELECT
			r.result_status,
			COALESCE(r.result_user_id::text, ''),
			COALESCE(r.result_session_id::text, ''),
			COALESCE(r.result_family_id::text, ''),
			COALESCE(r.result_refresh_token_id::text, ''),
			COALESCE(r.result_refresh_expires_at, 'epoch'::timestamptz),
			r.result_user_id IS NOT NULL,
			r.result_session_id IS NOT NULL,
			r.result_family_id IS NOT NULL,
			r.result_refresh_token_id IS NOT NULL,
			r.result_refresh_expires_at IS NOT NULL
		FROM auth.rotate_admin_refresh_token(
			$1::bytea, $2::uuid, $3::bytea, $4::timestamptz,
			$5::inet, $6::bytea
		) AS r
	`,
		input.PresentedTokenHash[:],
		input.NewRefreshTokenID,
		input.NewRefreshTokenHash[:],
		input.NewRefreshExpiresAt.UTC(),
		input.RequestIP.Unmap().String(),
		input.UserAgentHash[:],
	).Scan(
		&result.Status,
		&result.UserID,
		&result.SessionID,
		&result.FamilyID,
		&result.RefreshTokenID,
		&result.RefreshExpiresAt,
		&hasUserID,
		&hasSessionID,
		&hasFamilyID,
		&hasRefreshTokenID,
		&hasRefreshTokenExpires,
	); err != nil {
		if isAdminRefreshCredentialStale(err) {
			return AdminRefreshRotation{
				Status: AdminSessionRotateUserInactive,
			}, nil
		}
		return AdminRefreshRotation{}, fmt.Errorf(
			"%w: rotate refresh token by hash",
			ErrAdminSessionStoreUnavailable,
		)
	}

	if hasRefreshTokenExpires {
		result.RefreshExpiresAt = result.RefreshExpiresAt.UTC()
	} else {
		result.RefreshExpiresAt = time.Time{}
	}
	if !validAdminRefreshRotation(
		result,
		input,
		hasUserID,
		hasSessionID,
		hasFamilyID,
		hasRefreshTokenID,
		hasRefreshTokenExpires,
	) {
		return AdminRefreshRotation{}, fmt.Errorf(
			"%w: %w: invalid hash-only refresh result",
			ErrAdminSessionStoreUnavailable,
			ErrAdminSessionStoreProtocol,
		)
	}
	return result, nil
}

type RevokeAdminSessionInput struct {
	UserID        string
	SessionID     string
	FamilyID      string
	Reason        string
	RequestIP     netip.Addr
	UserAgentHash [32]byte
}

func (store *PostgresAdminSessionStore) Revoke(
	ctx context.Context,
	input RevokeAdminSessionInput,
) (AdminSessionCommandResult, error) {
	if store == nil || store.queryer == nil || ctx == nil || ctx.Err() != nil {
		return AdminSessionCommandResult{}, ErrAdminSessionStoreUnavailable
	}
	if !validRevokeAdminSessionInput(input) {
		return AdminSessionCommandResult{}, ErrInvalidAdminSessionCommand
	}

	var result AdminSessionCommandResult
	if err := store.queryer.QueryRow(ctx, `
		SELECT
			r.result_status,
			COALESCE(r.result_session_id::text, '')
		FROM auth.revoke_auth_session(
			$1::uuid, $2::uuid, $3::uuid, $4::text, $5::inet, $6::bytea
		) AS r
	`,
		input.UserID,
		input.SessionID,
		input.FamilyID,
		input.Reason,
		input.RequestIP.Unmap().String(),
		input.UserAgentHash[:],
	).Scan(
		&result.Status,
		&result.SessionID,
	); err != nil {
		return AdminSessionCommandResult{}, fmt.Errorf(
			"%w: revoke session",
			ErrAdminSessionStoreUnavailable,
		)
	}
	if !validRevokeAdminSessionResult(result, input) {
		return AdminSessionCommandResult{}, fmt.Errorf(
			"%w: invalid revoke-session result",
			ErrAdminSessionStoreUnavailable,
		)
	}
	return result, nil
}

// RevokeAdminSessionByRefreshHashInput contains no caller-supplied user,
// Session, or family identifier. PostgreSQL discovers and locks that scope
// solely through PresentedTokenHash.
type RevokeAdminSessionByRefreshHashInput struct {
	PresentedTokenHash [32]byte
	RequestIP          netip.Addr
	UserAgentHash      [32]byte
}

// AdminSessionHashLogoutResult intentionally carries no identity. Status is
// the complete protocol returned by the hash-only logout function.
type AdminSessionHashLogoutResult struct {
	Status string
}

// RevokeByRefreshHash invokes the browser-safe logout boundary. The dedicated
// Auth pool, not the ordinary API pool, must back this store in production.
func (store *PostgresAdminSessionStore) RevokeByRefreshHash(
	ctx context.Context,
	input RevokeAdminSessionByRefreshHashInput,
) (AdminSessionHashLogoutResult, error) {
	if store == nil || store.queryer == nil || ctx == nil || ctx.Err() != nil {
		return AdminSessionHashLogoutResult{}, ErrAdminSessionStoreUnavailable
	}
	if !validRevokeAdminSessionByRefreshHashInput(input) {
		return AdminSessionHashLogoutResult{}, ErrInvalidAdminSessionCommand
	}

	var result AdminSessionHashLogoutResult
	if err := store.queryer.QueryRow(ctx, `
		SELECT r.result_status
		FROM auth.revoke_admin_session_by_refresh_hash(
			$1::bytea, $2::inet, $3::bytea
		) AS r
	`,
		input.PresentedTokenHash[:],
		input.RequestIP.Unmap().String(),
		input.UserAgentHash[:],
	).Scan(&result.Status); err != nil {
		return AdminSessionHashLogoutResult{}, fmt.Errorf(
			"%w: revoke session by refresh hash",
			ErrAdminSessionStoreUnavailable,
		)
	}
	if !validAdminSessionHashLogoutStatus(result.Status) {
		return AdminSessionHashLogoutResult{}, fmt.Errorf(
			"%w: %w: invalid hash-only logout result",
			ErrAdminSessionStoreUnavailable,
			ErrAdminSessionStoreProtocol,
		)
	}
	return result, nil
}

type ActiveAdminSession struct {
	UserID            string
	SessionID         string
	FamilyID          string
	MFASatisfiedAt    time.Time
	ExpiresAt         time.Time
	CredentialVersion int64
}

// ValidateActive proves current database session and account state for every
// access-token-authenticated request. PostgreSQL statement time, not the API
// host clock, decides expiry and lock validity.
func (store *PostgresAdminSessionStore) ValidateActive(
	ctx context.Context,
	userID string,
	sessionID string,
) (ActiveAdminSession, error) {
	if store == nil || store.queryer == nil || ctx == nil || ctx.Err() != nil {
		return ActiveAdminSession{}, ErrAdminSessionStoreUnavailable
	}
	if !isCanonicalUUIDv7(userID) || !isCanonicalUUIDv7(sessionID) {
		return ActiveAdminSession{}, ErrAdminSessionNotActive
	}

	var session ActiveAdminSession
	err := store.queryer.QueryRow(ctx, `
		SELECT
			validation.result_user_id::text,
			validation.result_session_id::text,
			validation.result_family_id::text,
			validation.result_mfa_satisfied_at,
			validation.result_expires_at,
			validation.result_credential_version
		FROM auth.validate_admin_access_session(
			$1::uuid,
			$2::uuid
		) AS validation
	`, userID, sessionID).Scan(
		&session.UserID,
		&session.SessionID,
		&session.FamilyID,
		&session.MFASatisfiedAt,
		&session.ExpiresAt,
		&session.CredentialVersion,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return ActiveAdminSession{}, ErrAdminSessionNotActive
	}
	if err != nil {
		return ActiveAdminSession{}, fmt.Errorf(
			"%w: validate active session",
			ErrAdminSessionStoreUnavailable,
		)
	}
	if session.UserID != userID ||
		session.SessionID != sessionID ||
		!isCanonicalUUIDv7(session.FamilyID) ||
		session.MFASatisfiedAt.IsZero() ||
		session.ExpiresAt.IsZero() ||
		session.CredentialVersion < 1 {
		return ActiveAdminSession{}, ErrAdminSessionNotActive
	}
	session.MFASatisfiedAt = session.MFASatisfiedAt.UTC()
	session.ExpiresAt = session.ExpiresAt.UTC()
	return session, nil
}

const adminRefreshCredentialConstraint = "ck_auth_refresh_session_credential_current"

func isAdminRefreshCredentialStale(err error) bool {
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) &&
		postgresError.Code == "23514" &&
		postgresError.ConstraintName == adminRefreshCredentialConstraint
}

func validCreateAdminSessionInput(input CreateAdminSessionInput) bool {
	return isCanonicalUUIDv7(input.UserID) &&
		input.CredentialVersion >= 1 &&
		isCanonicalUUIDv7(input.ChallengeID) &&
		isCanonicalUUIDv7(input.SessionID) &&
		isCanonicalUUIDv7(input.FamilyID) &&
		isCanonicalUUIDv7(input.RefreshTokenID) &&
		nonzeroAdminSessionHash(input.RefreshTokenHash) &&
		input.RequestIP.Unmap().IsValid() &&
		validOptionalAdminSessionHash(input.DeviceFingerprintHash) &&
		nonzeroAdminSessionHash(input.UserAgentHash) &&
		!input.MFASatisfiedAt.IsZero() &&
		!input.SessionExpiresAt.IsZero() &&
		!input.RefreshExpiresAt.IsZero() &&
		!input.RefreshExpiresAt.After(input.SessionExpiresAt)
}

func validRotateAdminRefreshInput(input RotateAdminRefreshInput) bool {
	return isCanonicalUUIDv7(input.SessionID) &&
		isCanonicalUUIDv7(input.FamilyID) &&
		isCanonicalUUIDv7(input.NewRefreshTokenID) &&
		input.RequestIP.Unmap().IsValid() &&
		!input.NewRefreshExpiresAt.IsZero() &&
		nonzeroAdminSessionHash(input.PresentedTokenHash) &&
		nonzeroAdminSessionHash(input.NewRefreshTokenHash) &&
		nonzeroAdminSessionHash(input.UserAgentHash) &&
		input.PresentedTokenHash != input.NewRefreshTokenHash
}

func validRotateAdminRefreshByHashInput(
	input RotateAdminRefreshByHashInput,
) bool {
	requestIP := input.RequestIP.Unmap()
	return isCanonicalUUIDv7(input.NewRefreshTokenID) &&
		requestIP.IsValid() &&
		requestIP.Zone() == "" &&
		!input.NewRefreshExpiresAt.IsZero() &&
		nonzeroAdminSessionHash(input.PresentedTokenHash) &&
		nonzeroAdminSessionHash(input.NewRefreshTokenHash) &&
		nonzeroAdminSessionHash(input.UserAgentHash) &&
		input.PresentedTokenHash != input.NewRefreshTokenHash
}

func validRevokeAdminSessionInput(input RevokeAdminSessionInput) bool {
	switch input.Reason {
	case "LOGOUT", "ADMIN_REVOKE", "SECURITY_RESPONSE",
		"PASSWORD_CHANGED", "USER_DISABLED":
	default:
		return false
	}
	return isCanonicalUUIDv7(input.UserID) &&
		isCanonicalUUIDv7(input.SessionID) &&
		isCanonicalUUIDv7(input.FamilyID) &&
		input.RequestIP.Unmap().IsValid() &&
		nonzeroAdminSessionHash(input.UserAgentHash)
}

func validRevokeAdminSessionByRefreshHashInput(
	input RevokeAdminSessionByRefreshHashInput,
) bool {
	requestIP := input.RequestIP.Unmap()
	return nonzeroAdminSessionHash(input.PresentedTokenHash) &&
		requestIP.IsValid() &&
		requestIP.Zone() == "" &&
		nonzeroAdminSessionHash(input.UserAgentHash)
}

func validAdminSessionHashLogoutStatus(status string) bool {
	switch status {
	case AdminSessionRevokeRevoked,
		AdminSessionRevokeAlreadyRevoked,
		AdminSessionRevokeAlreadyCompromised,
		AdminSessionRevokeExpired,
		AdminSessionRevokeUserInactiveRevoked,
		AdminSessionRevokeTokenNotFound,
		AdminSessionRevokeInvalid,
		AdminSessionRevokeTokenInvalidState,
		AdminSessionRevokeNotFound,
		AdminSessionRevokeScopeMismatch:
		return true
	default:
		return false
	}
}

func nonzeroAdminSessionHash(value [32]byte) bool {
	return value != [32]byte{}
}

func validOptionalAdminSessionHash(value []byte) bool {
	if len(value) == 0 {
		return true
	}
	if len(value) != 32 {
		return false
	}
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined != 0
}

func validCreateAdminSessionResult(
	result AdminSessionCommandResult,
	input CreateAdminSessionInput,
) bool {
	switch result.Status {
	case AdminSessionCreateCreated:
		return result.SessionID == input.SessionID &&
			result.RefreshTokenID == input.RefreshTokenID
	case AdminSessionCreateInvalid,
		AdminSessionCreateUserInactive,
		AdminSessionCreateMFARequired,
		AdminSessionCreateConflict,
		AdminSessionCreateStale,
		AdminSessionCreateChallengeNotFound,
		AdminSessionCreateBindingMismatch,
		AdminSessionCreateChallengeNotConsumed,
		AdminSessionCreateChallengeTooOld:
		return result.SessionID == "" && result.RefreshTokenID == ""
	default:
		return false
	}
}

func validRotateAdminSessionResult(
	result AdminSessionCommandResult,
	input RotateAdminRefreshInput,
) bool {
	if result.SessionID != "" && result.SessionID != input.SessionID {
		return false
	}
	switch result.Status {
	case AdminSessionRotateRotated:
		return result.SessionID == input.SessionID &&
			result.RefreshTokenID == input.NewRefreshTokenID
	case AdminSessionRotateReuseDetected,
		AdminSessionRotateTokenNotFound,
		AdminSessionRotateScopeMismatch,
		AdminSessionRotateCompromised,
		AdminSessionRotateRevoked,
		AdminSessionRotateSessionExpired,
		AdminSessionRotateUserInactive,
		AdminSessionRotateTokenRevoked,
		AdminSessionRotateTokenExpired,
		AdminSessionRotateTokenInvalidState,
		AdminSessionRotateInvalid,
		AdminSessionRotateConflict:
		return result.RefreshTokenID == ""
	default:
		return false
	}
}

func validAdminRefreshRotation(
	result AdminRefreshRotation,
	input RotateAdminRefreshByHashInput,
	hasUserID bool,
	hasSessionID bool,
	hasFamilyID bool,
	hasRefreshTokenID bool,
	hasRefreshTokenExpires bool,
) bool {
	if result.Status == AdminSessionRotateRotated {
		return hasUserID &&
			hasSessionID &&
			hasFamilyID &&
			hasRefreshTokenID &&
			hasRefreshTokenExpires &&
			isCanonicalUUIDv7(result.UserID) &&
			isCanonicalUUIDv7(result.SessionID) &&
			isCanonicalUUIDv7(result.FamilyID) &&
			result.RefreshTokenID == input.NewRefreshTokenID &&
			!result.RefreshExpiresAt.IsZero() &&
			result.RefreshExpiresAt.Nanosecond() == 0 &&
			!result.RefreshExpiresAt.After(input.NewRefreshExpiresAt.UTC())
	}

	switch result.Status {
	case AdminSessionRotateReuseDetected,
		AdminSessionRotateTokenNotFound,
		AdminSessionRotateCompromised,
		AdminSessionRotateRevoked,
		AdminSessionRotateSessionExpired,
		AdminSessionRotateUserInactive,
		AdminSessionRotateTokenRevoked,
		AdminSessionRotateTokenExpired,
		AdminSessionRotateTokenInvalidState,
		AdminSessionRotateInvalid,
		AdminSessionRotateConflict:
	default:
		return false
	}
	return !hasUserID &&
		!hasSessionID &&
		!hasFamilyID &&
		!hasRefreshTokenID &&
		!hasRefreshTokenExpires &&
		result.UserID == "" &&
		result.SessionID == "" &&
		result.FamilyID == "" &&
		result.RefreshTokenID == "" &&
		result.RefreshExpiresAt.IsZero()
}

func validRevokeAdminSessionResult(
	result AdminSessionCommandResult,
	input RevokeAdminSessionInput,
) bool {
	if result.RefreshTokenID != "" ||
		(result.SessionID != "" && result.SessionID != input.SessionID) {
		return false
	}
	switch result.Status {
	case AdminSessionRevokeRevoked,
		AdminSessionRevokeAlreadyRevoked,
		AdminSessionRevokeAlreadyCompromised,
		AdminSessionRevokeExpired,
		AdminSessionRevokeUserInactiveRevoked:
		return result.SessionID == input.SessionID
	case AdminSessionRevokeNotFound,
		AdminSessionRevokeScopeMismatch,
		AdminSessionRevokeInvalid:
		return result.SessionID == ""
	default:
		return false
	}
}
