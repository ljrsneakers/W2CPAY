package auth

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/mail"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalidInitialAdminTOTPEnrollmentStoreConfig = errors.New(
		"invalid initial administrator TOTP enrollment store configuration",
	)
	ErrInvalidInitialAdminTOTPEnrollmentCommand = errors.New(
		"invalid initial administrator TOTP enrollment command",
	)
	ErrInitialAdminTOTPEnrollmentStoreUnavailable = errors.New(
		"initial administrator TOTP enrollment store unavailable",
	)
)

const (
	initialAdminTOTPEnrollmentLoadStatusReady             = "READY"
	initialAdminTOTPEnrollmentLoadStatusUnavailable       = "INITIAL_ADMIN_UNAVAILABLE"
	initialAdminTOTPEnrollmentLoadStatusUserNotActive     = "USER_NOT_ACTIVE"
	initialAdminTOTPEnrollmentLoadStatusBindingInvalid    = "BINDING_INVALID"
	initialAdminTOTPEnrollmentLoadStatusAlreadyEnrolled   = "ALREADY_ENROLLED"
	initialAdminTOTPEnrollmentLoadStatusAlreadyActivated  = "ALREADY_ACTIVATED"
	initialAdminTOTPEnrollmentActivationStatusActivated   = "ACTIVATED"
	initialAdminTOTPEnrollmentActivationStatusConflict    = "CONFLICT"
	initialAdminTOTPEnrollmentActivationStatusInvalid     = "INVALID_INPUT"
	initialAdminTOTPEnrollmentActivationStatusStale       = "STALE_CREDENTIAL_VERSION"
	initialAdminTOTPEnrollmentActivationStatusIdempotency = "IDEMPOTENCY_CONFLICT"
)

type initialAdminTOTPEnrollmentRowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type initialAdminTOTPEnrollmentLoadResult struct {
	Status               string
	UserID               string
	Email                string
	CredentialVersion    int64
	HasUserID            bool
	HasEmail             bool
	HasCredentialVersion bool
}

type initialAdminTOTPEnrollmentActivationCommand struct {
	ExpectedUserID            string
	MethodID                  string
	ExpectedCredentialVersion int64
	Envelope                  MFASecretEnvelope
	VerifiedTimestep          int64
}

type initialAdminTOTPEnrollmentActivationResult struct {
	Status               string
	UserID               string
	MethodID             string
	CredentialVersion    int64
	ActivatedAt          time.Time
	HasUserID            bool
	HasMethodID          bool
	HasCredentialVersion bool
	HasActivatedAt       bool
}

type initialAdminTOTPEnrollmentStore interface {
	loadInitialAdminTOTPEnrollment(
		ctx context.Context,
	) (initialAdminTOTPEnrollmentLoadResult, error)
	activateInitialAdminTOTP(
		ctx context.Context,
		command initialAdminTOTPEnrollmentActivationCommand,
	) (initialAdminTOTPEnrollmentActivationResult, error)
}

// PostgresInitialAdminTOTPEnrollmentStore is restricted to the offline
// bootstrap database role. It has no table-level API and delegates the complete
// one-time activation transition to the SECURITY DEFINER functions installed by
// migration 000014.
type PostgresInitialAdminTOTPEnrollmentStore struct {
	queryer initialAdminTOTPEnrollmentRowQuerier
}

func NewPostgresInitialAdminTOTPEnrollmentStore(
	pool *pgxpool.Pool,
) (*PostgresInitialAdminTOTPEnrollmentStore, error) {
	if pool == nil {
		return nil, ErrInvalidInitialAdminTOTPEnrollmentStoreConfig
	}
	return newPostgresInitialAdminTOTPEnrollmentStore(pool)
}

func newPostgresInitialAdminTOTPEnrollmentStore(
	queryer initialAdminTOTPEnrollmentRowQuerier,
) (*PostgresInitialAdminTOTPEnrollmentStore, error) {
	if isNilAuthValue(queryer) {
		return nil, ErrInvalidInitialAdminTOTPEnrollmentStoreConfig
	}
	return &PostgresInitialAdminTOTPEnrollmentStore{queryer: queryer}, nil
}

func (store *PostgresInitialAdminTOTPEnrollmentStore) loadInitialAdminTOTPEnrollment(
	ctx context.Context,
) (initialAdminTOTPEnrollmentLoadResult, error) {
	if !usableInitialAdminTOTPEnrollmentStore(store, ctx) {
		return initialAdminTOTPEnrollmentLoadResult{},
			ErrInitialAdminTOTPEnrollmentStoreUnavailable
	}

	var result initialAdminTOTPEnrollmentLoadResult
	err := store.queryer.QueryRow(ctx, `
		SELECT
			e.result_status,
			COALESCE(e.result_user_id::text, ''),
			COALESCE(e.result_email, ''),
			COALESCE(e.result_credential_version, 0),
			e.result_user_id IS NOT NULL,
			e.result_email IS NOT NULL,
			e.result_credential_version IS NOT NULL
		FROM auth.load_initial_super_admin_totp_enrollment() AS e
	`).Scan(
		&result.Status,
		&result.UserID,
		&result.Email,
		&result.CredentialVersion,
		&result.HasUserID,
		&result.HasEmail,
		&result.HasCredentialVersion,
	)
	if err != nil {
		return initialAdminTOTPEnrollmentLoadResult{}, fmt.Errorf(
			"%w: load enrollment",
			ErrInitialAdminTOTPEnrollmentStoreUnavailable,
		)
	}
	if !validInitialAdminTOTPEnrollmentLoadResult(result) {
		return initialAdminTOTPEnrollmentLoadResult{}, fmt.Errorf(
			"%w: invalid load result",
			ErrInitialAdminTOTPEnrollmentStoreUnavailable,
		)
	}
	return result, nil
}

func (store *PostgresInitialAdminTOTPEnrollmentStore) activateInitialAdminTOTP(
	ctx context.Context,
	command initialAdminTOTPEnrollmentActivationCommand,
) (initialAdminTOTPEnrollmentActivationResult, error) {
	if !usableInitialAdminTOTPEnrollmentStore(store, ctx) {
		return initialAdminTOTPEnrollmentActivationResult{},
			ErrInitialAdminTOTPEnrollmentStoreUnavailable
	}
	if !validInitialAdminTOTPEnrollmentActivationCommand(command) {
		return initialAdminTOTPEnrollmentActivationResult{},
			ErrInvalidInitialAdminTOTPEnrollmentCommand
	}

	var result initialAdminTOTPEnrollmentActivationResult
	err := store.queryer.QueryRow(ctx, `
		SELECT
			e.result_status,
			COALESCE(e.result_user_id::text, ''),
			COALESCE(e.result_method_id::text, ''),
			COALESCE(e.result_credential_version, 0),
			COALESCE(e.result_activated_at, 'epoch'::timestamptz),
			e.result_user_id IS NOT NULL,
			e.result_method_id IS NOT NULL,
			e.result_credential_version IS NOT NULL,
			e.result_activated_at IS NOT NULL
		FROM auth.activate_initial_super_admin_totp(
			$1::uuid,
			$2::bigint,
			$3::bytea,
			$4::bytea,
			$5::integer,
			$6::bigint
		) AS e
	`,
		command.MethodID,
		command.ExpectedCredentialVersion,
		command.Envelope.Ciphertext,
		command.Envelope.Nonce,
		command.Envelope.KeyVersion,
		command.VerifiedTimestep,
	).Scan(
		&result.Status,
		&result.UserID,
		&result.MethodID,
		&result.CredentialVersion,
		&result.ActivatedAt,
		&result.HasUserID,
		&result.HasMethodID,
		&result.HasCredentialVersion,
		&result.HasActivatedAt,
	)
	if err != nil {
		return initialAdminTOTPEnrollmentActivationResult{}, fmt.Errorf(
			"%w: activate enrollment",
			ErrInitialAdminTOTPEnrollmentStoreUnavailable,
		)
	}
	if result.HasActivatedAt {
		result.ActivatedAt = result.ActivatedAt.UTC()
	} else {
		result.ActivatedAt = time.Time{}
	}
	if !validInitialAdminTOTPEnrollmentActivationResult(result) {
		return initialAdminTOTPEnrollmentActivationResult{}, fmt.Errorf(
			"%w: invalid activation result",
			ErrInitialAdminTOTPEnrollmentStoreUnavailable,
		)
	}
	return result, nil
}

func validInitialAdminTOTPEnrollmentLoadResult(
	result initialAdminTOTPEnrollmentLoadResult,
) bool {
	switch result.Status {
	case initialAdminTOTPEnrollmentLoadStatusUnavailable:
		return zeroInitialAdminTOTPEnrollmentLoadResult(result)
	case initialAdminTOTPEnrollmentLoadStatusReady,
		initialAdminTOTPEnrollmentLoadStatusUserNotActive,
		initialAdminTOTPEnrollmentLoadStatusBindingInvalid,
		initialAdminTOTPEnrollmentLoadStatusAlreadyEnrolled,
		initialAdminTOTPEnrollmentLoadStatusAlreadyActivated:
		return result.HasUserID &&
			result.HasEmail &&
			result.HasCredentialVersion &&
			isCanonicalUUIDv7(result.UserID) &&
			validInitialAdminTOTPEnrollmentEmail(result.Email) &&
			result.CredentialVersion >= 1 &&
			result.CredentialVersion < math.MaxInt64
	default:
		return false
	}
}

func zeroInitialAdminTOTPEnrollmentLoadResult(
	result initialAdminTOTPEnrollmentLoadResult,
) bool {
	return !result.HasUserID &&
		!result.HasEmail &&
		!result.HasCredentialVersion &&
		result.UserID == "" &&
		result.Email == "" &&
		result.CredentialVersion == 0
}

func validInitialAdminTOTPEnrollmentActivationCommand(
	command initialAdminTOTPEnrollmentActivationCommand,
) bool {
	return isCanonicalUUIDv7(command.ExpectedUserID) &&
		isCanonicalUUIDv7(command.MethodID) &&
		command.ExpectedCredentialVersion >= 1 &&
		command.ExpectedCredentialVersion < math.MaxInt64 &&
		len(command.Envelope.Ciphertext) >= MinTOTPSecretSize+mfaSecretTagSize &&
		len(command.Envelope.Ciphertext) <= MaxTOTPSecretSize+mfaSecretTagSize &&
		len(command.Envelope.Nonce) == MFASecretNonceSize &&
		command.Envelope.KeyVersion >= 1 &&
		command.VerifiedTimestep >= 0
}

func validInitialAdminTOTPEnrollmentActivationResult(
	result initialAdminTOTPEnrollmentActivationResult,
) bool {
	switch result.Status {
	case initialAdminTOTPEnrollmentActivationStatusActivated,
		initialAdminTOTPEnrollmentLoadStatusAlreadyActivated,
		initialAdminTOTPEnrollmentActivationStatusIdempotency:
		return fullInitialAdminTOTPEnrollmentActivationResult(result)
	case initialAdminTOTPEnrollmentLoadStatusUnavailable:
		return zeroInitialAdminTOTPEnrollmentActivationResult(result)
	case initialAdminTOTPEnrollmentLoadStatusUserNotActive,
		initialAdminTOTPEnrollmentLoadStatusBindingInvalid,
		initialAdminTOTPEnrollmentActivationStatusStale,
		initialAdminTOTPEnrollmentActivationStatusConflict:
		return userCredentialInitialAdminTOTPEnrollmentActivationResult(result)
	case initialAdminTOTPEnrollmentActivationStatusInvalid:
		return zeroInitialAdminTOTPEnrollmentActivationResult(result) ||
			userOnlyInitialAdminTOTPEnrollmentActivationResult(result)
	case initialAdminTOTPEnrollmentLoadStatusAlreadyEnrolled:
		return fullInitialAdminTOTPEnrollmentActivationResult(result) ||
			userCredentialInitialAdminTOTPEnrollmentActivationResult(result)
	default:
		return false
	}
}

func fullInitialAdminTOTPEnrollmentActivationResult(
	result initialAdminTOTPEnrollmentActivationResult,
) bool {
	return result.HasUserID &&
		result.HasMethodID &&
		result.HasCredentialVersion &&
		result.HasActivatedAt &&
		isCanonicalUUIDv7(result.UserID) &&
		isCanonicalUUIDv7(result.MethodID) &&
		result.CredentialVersion >= 1 &&
		!result.ActivatedAt.IsZero()
}

func userCredentialInitialAdminTOTPEnrollmentActivationResult(
	result initialAdminTOTPEnrollmentActivationResult,
) bool {
	return result.HasUserID &&
		!result.HasMethodID &&
		result.HasCredentialVersion &&
		!result.HasActivatedAt &&
		isCanonicalUUIDv7(result.UserID) &&
		result.MethodID == "" &&
		result.CredentialVersion >= 1 &&
		result.ActivatedAt.IsZero()
}

func userOnlyInitialAdminTOTPEnrollmentActivationResult(
	result initialAdminTOTPEnrollmentActivationResult,
) bool {
	return result.HasUserID &&
		!result.HasMethodID &&
		!result.HasCredentialVersion &&
		!result.HasActivatedAt &&
		isCanonicalUUIDv7(result.UserID) &&
		result.MethodID == "" &&
		result.CredentialVersion == 0 &&
		result.ActivatedAt.IsZero()
}

func zeroInitialAdminTOTPEnrollmentActivationResult(
	result initialAdminTOTPEnrollmentActivationResult,
) bool {
	return !result.HasUserID &&
		!result.HasMethodID &&
		!result.HasCredentialVersion &&
		!result.HasActivatedAt &&
		result.UserID == "" &&
		result.MethodID == "" &&
		result.CredentialVersion == 0 &&
		result.ActivatedAt.IsZero()
}

func validInitialAdminTOTPEnrollmentEmail(value string) bool {
	if value == "" || value != strings.TrimSpace(value) {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && strings.EqualFold(address.Address, value)
}

func usableInitialAdminTOTPEnrollmentStore(
	store *PostgresInitialAdminTOTPEnrollmentStore,
	ctx context.Context,
) bool {
	return store != nil &&
		!isNilAuthValue(store.queryer) &&
		ctx != nil &&
		ctx.Err() == nil
}
