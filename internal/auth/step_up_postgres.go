package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrInvalidAdminStepUpStoreConfig = errors.New(
		"invalid administrator step-up store configuration",
	)
	ErrInvalidAdminStepUpStoreCommand = errors.New(
		"invalid administrator step-up store command",
	)
	ErrAdminStepUpStoreUnavailable = errors.New(
		"administrator step-up store unavailable",
	)
)

type adminStepUpRowQuerier interface {
	QueryRow(
		context.Context,
		string,
		...any,
	) pgx.Row
}

// PostgresAdminStepUpStore exposes no direct table operation. The dedicated
// auth capability may execute only the four narrow SECURITY DEFINER functions
// installed by migration 000016.
type PostgresAdminStepUpStore struct {
	queryer adminStepUpRowQuerier
}

func NewPostgresAdminStepUpStore(
	queryer adminStepUpRowQuerier,
) (*PostgresAdminStepUpStore, error) {
	if isNilAuthValue(queryer) {
		return nil, ErrInvalidAdminStepUpStoreConfig
	}
	return &PostgresAdminStepUpStore{queryer: queryer}, nil
}

func (store *PostgresAdminStepUpStore) createAdminStepUpChallenge(
	ctx context.Context,
	principal AdminRequestPrincipal,
	binding AdminStepUpBinding,
	challengeHash [sha256.Size]byte,
	browserBindingHash [sha256.Size]byte,
	requestIP netip.Addr,
	ttlSeconds int,
	maxAttempts int,
) (adminStepUpCreateResult, error) {
	normalizedIP, ipValid := normalizeAdminMFARequestIP(requestIP)
	if !usableAdminStepUpStore(store, ctx) ||
		!validAdminStepUpPrincipal(principal) ||
		!validAdminStepUpBinding(binding) ||
		isZeroSHA256(challengeHash) ||
		isZeroSHA256(browserBindingHash) ||
		!ipValid ||
		ttlSeconds < int(minAdminStepUpChallengeTTL/time.Second) ||
		ttlSeconds > int(maxAdminStepUpChallengeTTL/time.Second) ||
		maxAttempts < minAdminStepUpMaxAttempts ||
		maxAttempts > maxAdminStepUpMaxAttempts {
		return adminStepUpCreateResult{},
			ErrInvalidAdminStepUpStoreCommand
	}

	var result adminStepUpCreateResult
	err := store.queryer.QueryRow(ctx, `
		SELECT
			step_up.result_status,
			COALESCE(step_up.result_expires_at, 'epoch'::timestamptz),
			step_up.result_expires_at IS NOT NULL
		FROM auth.create_admin_step_up_challenge(
			$1::uuid,
			$2::uuid,
			$3::varchar,
			$4::varchar,
			$5::uuid,
			$6::bytea,
			$7::bytea,
			$8::bytea,
			$9::inet,
			$10::integer,
			$11::integer
		) AS step_up
	`,
		principal.UserID,
		principal.SessionID,
		binding.ActionCode,
		binding.ResourceType,
		binding.ResourceID,
		binding.RequestHash[:],
		challengeHash[:],
		browserBindingHash[:],
		normalizedIP.String(),
		ttlSeconds,
		maxAttempts,
	).Scan(
		&result.Status,
		&result.ExpiresAt,
		&result.HasExpiresAt,
	)
	if err != nil {
		return adminStepUpCreateResult{}, fmt.Errorf(
			"%w: create challenge",
			ErrAdminStepUpStoreUnavailable,
		)
	}
	normalizeAdminStepUpResultTime(&result.ExpiresAt, result.HasExpiresAt)
	return result, nil
}

func (store *PostgresAdminStepUpStore) loadAdminStepUpChallenge(
	ctx context.Context,
	principal AdminRequestPrincipal,
	challengeHash [sha256.Size]byte,
	browserBindingHash [sha256.Size]byte,
	requestIP netip.Addr,
) (adminStepUpLoadResult, error) {
	normalizedIP, ipValid := normalizeAdminMFARequestIP(requestIP)
	if !usableAdminStepUpStore(store, ctx) ||
		!validAdminStepUpPrincipal(principal) ||
		!ipValid {
		return adminStepUpLoadResult{},
			ErrInvalidAdminStepUpStoreCommand
	}

	var result adminStepUpLoadResult
	err := store.queryer.QueryRow(ctx, `
		SELECT
			step_up.result_status,
			COALESCE(step_up.result_user_id::text, ''),
			COALESCE(step_up.result_session_id::text, ''),
			COALESCE(step_up.result_mfa_method_id::text, ''),
			COALESCE(step_up.result_secret_ciphertext, ''::bytea),
			COALESCE(step_up.result_secret_nonce, ''::bytea),
			COALESCE(step_up.result_secret_key_version, 0),
			COALESCE(step_up.result_expires_at, 'epoch'::timestamptz),
			COALESCE(step_up.result_attempt_count, 0),
			COALESCE(step_up.result_max_attempts, 0),
			COALESCE(step_up.result_credential_version, 0),
			step_up.result_user_id IS NOT NULL,
			step_up.result_session_id IS NOT NULL,
			step_up.result_mfa_method_id IS NOT NULL,
			step_up.result_secret_ciphertext IS NOT NULL,
			step_up.result_secret_nonce IS NOT NULL,
			step_up.result_secret_key_version IS NOT NULL,
			step_up.result_expires_at IS NOT NULL,
			step_up.result_attempt_count IS NOT NULL,
			step_up.result_max_attempts IS NOT NULL,
			step_up.result_credential_version IS NOT NULL
		FROM auth.load_admin_step_up_challenge(
			$1::bytea,
			$2::bytea,
			$3::uuid,
			$4::uuid,
			$5::inet
		) AS step_up
	`,
		challengeHash[:],
		browserBindingHash[:],
		principal.UserID,
		principal.SessionID,
		normalizedIP.String(),
	).Scan(
		&result.Status,
		&result.UserID,
		&result.SessionID,
		&result.MFAMethodID,
		&result.SecretCiphertext,
		&result.SecretNonce,
		&result.SecretKeyVersion,
		&result.ExpiresAt,
		&result.AttemptCount,
		&result.MaxAttempts,
		&result.CredentialVersion,
		&result.HasUserID,
		&result.HasSessionID,
		&result.HasMFAMethodID,
		&result.HasSecretCiphertext,
		&result.HasSecretNonce,
		&result.HasSecretKeyVersion,
		&result.HasExpiresAt,
		&result.HasAttemptCount,
		&result.HasMaxAttempts,
		&result.HasCredentialVersion,
	)
	if err != nil {
		return adminStepUpLoadResult{}, fmt.Errorf(
			"%w: load challenge",
			ErrAdminStepUpStoreUnavailable,
		)
	}
	normalizeAdminStepUpResultTime(&result.ExpiresAt, result.HasExpiresAt)
	return result, nil
}

func (store *PostgresAdminStepUpStore) recordAdminStepUpFailure(
	ctx context.Context,
	principal AdminRequestPrincipal,
	challengeHash [sha256.Size]byte,
	browserBindingHash [sha256.Size]byte,
	requestIP netip.Addr,
) (adminStepUpFailureResult, error) {
	normalizedIP, ipValid := normalizeAdminMFARequestIP(requestIP)
	if !usableAdminStepUpStore(store, ctx) ||
		!validAdminStepUpPrincipal(principal) ||
		isZeroSHA256(challengeHash) ||
		isZeroSHA256(browserBindingHash) ||
		!ipValid {
		return adminStepUpFailureResult{},
			ErrInvalidAdminStepUpStoreCommand
	}

	var result adminStepUpFailureResult
	err := store.queryer.QueryRow(ctx, `
		SELECT
			step_up.result_status,
			COALESCE(step_up.result_attempt_count, 0),
			step_up.result_attempt_count IS NOT NULL
		FROM auth.record_admin_step_up_failure(
			$1::bytea,
			$2::bytea,
			$3::uuid,
			$4::uuid,
			$5::inet
		) AS step_up
	`,
		challengeHash[:],
		browserBindingHash[:],
		principal.UserID,
		principal.SessionID,
		normalizedIP.String(),
	).Scan(
		&result.Status,
		&result.AttemptCount,
		&result.HasAttemptCount,
	)
	if err != nil {
		return adminStepUpFailureResult{}, fmt.Errorf(
			"%w: record challenge failure",
			ErrAdminStepUpStoreUnavailable,
		)
	}
	return result, nil
}

func (store *PostgresAdminStepUpStore) completeAdminStepUpChallenge(
	ctx context.Context,
	principal AdminRequestPrincipal,
	challengeHash [sha256.Size]byte,
	browserBindingHash [sha256.Size]byte,
	requestIP netip.Addr,
	timeStep int64,
	proofHash [sha256.Size]byte,
	grantTTLSeconds int,
) (adminStepUpCompleteResult, error) {
	normalizedIP, ipValid := normalizeAdminMFARequestIP(requestIP)
	if !usableAdminStepUpStore(store, ctx) ||
		!validAdminStepUpPrincipal(principal) ||
		isZeroSHA256(challengeHash) ||
		isZeroSHA256(browserBindingHash) ||
		isZeroSHA256(proofHash) ||
		!ipValid ||
		timeStep < 0 ||
		grantTTLSeconds < int(minAdminStepUpGrantTTL/time.Second) ||
		grantTTLSeconds > int(maxAdminStepUpGrantTTL/time.Second) {
		return adminStepUpCompleteResult{},
			ErrInvalidAdminStepUpStoreCommand
	}

	var result adminStepUpCompleteResult
	err := store.queryer.QueryRow(ctx, `
		SELECT
			step_up.result_status,
			COALESCE(
				step_up.result_grant_expires_at,
				'epoch'::timestamptz
			),
			step_up.result_grant_expires_at IS NOT NULL
		FROM auth.complete_admin_step_up_challenge(
			$1::bytea,
			$2::bytea,
			$3::uuid,
			$4::uuid,
			$5::inet,
			$6::bigint,
			$7::bytea,
			$8::integer
		) AS step_up
	`,
		challengeHash[:],
		browserBindingHash[:],
		principal.UserID,
		principal.SessionID,
		normalizedIP.String(),
		timeStep,
		proofHash[:],
		grantTTLSeconds,
	).Scan(
		&result.Status,
		&result.ExpiresAt,
		&result.HasExpiresAt,
	)
	if err != nil {
		return adminStepUpCompleteResult{}, fmt.Errorf(
			"%w: complete challenge",
			ErrAdminStepUpStoreUnavailable,
		)
	}
	normalizeAdminStepUpResultTime(&result.ExpiresAt, result.HasExpiresAt)
	return result, nil
}

func usableAdminStepUpStore(
	store *PostgresAdminStepUpStore,
	ctx context.Context,
) bool {
	return store != nil &&
		!isNilAuthValue(store.queryer) &&
		ctx != nil &&
		ctx.Err() == nil
}

func normalizeAdminStepUpResultTime(value *time.Time, present bool) {
	if value == nil {
		return
	}
	if present {
		*value = value.UTC()
		return
	}
	*value = time.Time{}
}
