package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalidAdminMFAChallengeStoreConfig = errors.New(
		"invalid administrator MFA challenge store configuration",
	)
	ErrInvalidAdminMFAChallengeCommand = errors.New(
		"invalid administrator MFA challenge command",
	)
	ErrAdminMFAChallengeStoreUnavailable = errors.New(
		"administrator MFA challenge store unavailable",
	)
)

type adminMFAChallengeRowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// PostgresAdminMFAChallengeStore delegates every LOGIN-TOTP transition to the
// SECURITY DEFINER functions installed by migrations 000010 and 000011. It
// passes only pre-auth/client digests across the application boundary and
// has no table-level mutation API.
type PostgresAdminMFAChallengeStore struct {
	queryer adminMFAChallengeRowQuerier
}

func NewPostgresAdminMFAChallengeStore(
	pool *pgxpool.Pool,
) (*PostgresAdminMFAChallengeStore, error) {
	if pool == nil {
		return nil, ErrInvalidAdminMFAChallengeStoreConfig
	}
	return newPostgresAdminMFAChallengeStore(pool)
}

// newPostgresAdminMFAChallengeStore accepts pgx.Tx as well as a pool for unit
// composition. Production completion is already atomic inside the 000011
// SECURITY DEFINER function and must not hold a client transaction across
// Redis, decryption, or TOTP verification.
func newPostgresAdminMFAChallengeStore(
	queryer adminMFAChallengeRowQuerier,
) (*PostgresAdminMFAChallengeStore, error) {
	if isNilAuthValue(queryer) {
		return nil, ErrInvalidAdminMFAChallengeStoreConfig
	}
	return &PostgresAdminMFAChallengeStore{queryer: queryer}, nil
}

func (store *PostgresAdminMFAChallengeStore) createAdminMFAChallenge(
	ctx context.Context,
	userID string,
	credentialVersion int64,
	requestIP netip.Addr,
	preauthTokenHash [sha256.Size]byte,
	clientBindingHash AdminMFAClientBindingHash,
	ttlSeconds int,
	maxAttempts int,
) (adminMFAChallengeCreateResult, error) {
	if !usableAdminMFAChallengeStore(store, ctx) {
		return adminMFAChallengeCreateResult{},
			ErrAdminMFAChallengeStoreUnavailable
	}
	normalizedIP, ipValid := normalizeAdminMFARequestIP(requestIP)
	if !isCanonicalUUIDv7(userID) ||
		credentialVersion < 1 ||
		!ipValid ||
		!validAdminMFAPreauthDigest(preauthTokenHash) ||
		!validAdminMFAClientBindingHash(clientBindingHash) ||
		ttlSeconds < int(minAdminMFAChallengeTTL/time.Second) ||
		ttlSeconds > int(maxAdminMFAChallengeTTL/time.Second) ||
		maxAttempts < minAdminMFAChallengeMaxAttempts ||
		maxAttempts > maxAdminMFAChallengeMaxAttempts {
		return adminMFAChallengeCreateResult{},
			ErrInvalidAdminMFAChallengeCommand
	}

	var result adminMFAChallengeCreateResult
	err := store.queryer.QueryRow(ctx, `
		SELECT
			c.result_status,
			COALESCE(c.result_expires_at, 'epoch'::timestamptz),
			c.result_expires_at IS NOT NULL
		FROM auth.create_admin_login_mfa_preauth(
			$1::uuid,
			$2::bigint,
			$3::inet,
			$4::bytea,
			$5::bytea,
			$6::integer,
			$7::integer
		) AS c
	`,
		userID,
		credentialVersion,
		normalizedIP.String(),
		preauthTokenHash[:],
		clientBindingHash[:],
		ttlSeconds,
		maxAttempts,
	).Scan(
		&result.Status,
		&result.ExpiresAt,
		&result.HasExpiresAt,
	)
	if err != nil {
		return adminMFAChallengeCreateResult{}, fmt.Errorf(
			"%w: create login challenge",
			ErrAdminMFAChallengeStoreUnavailable,
		)
	}
	if result.HasExpiresAt {
		result.ExpiresAt = result.ExpiresAt.UTC()
	} else {
		result.ExpiresAt = time.Time{}
	}
	return result, nil
}

func (store *PostgresAdminMFAChallengeStore) loadAdminMFAChallenge(
	ctx context.Context,
	preauthTokenHash [sha256.Size]byte,
	clientBindingHash AdminMFAClientBindingHash,
	requestIP netip.Addr,
) (adminMFAChallengeLoadResult, error) {
	if !usableAdminMFAChallengeStore(store, ctx) {
		return adminMFAChallengeLoadResult{},
			ErrAdminMFAChallengeStoreUnavailable
	}
	normalizedIP, ipValid := normalizeAdminMFARequestIP(requestIP)
	// The all-zero token digest is the reserved malformed-carrier lookup. The
	// SQL constraint guarantees it cannot match a persisted challenge.
	if !ipValid {
		return adminMFAChallengeLoadResult{},
			ErrInvalidAdminMFAChallengeCommand
	}

	var result adminMFAChallengeLoadResult
	err := store.queryer.QueryRow(ctx, `
		SELECT
			c.result_status,
			COALESCE(c.result_user_id::text, ''),
			COALESCE(c.result_mfa_method_id::text, ''),
			COALESCE(c.result_secret_ciphertext, ''::bytea),
			COALESCE(c.result_secret_nonce, ''::bytea),
			COALESCE(c.result_secret_key_version, 0),
			COALESCE(c.result_expires_at, 'epoch'::timestamptz),
			COALESCE(c.result_attempt_count, 0),
			COALESCE(c.result_max_attempts, 0),
			COALESCE(c.result_credential_version, 0),
			c.result_user_id IS NOT NULL,
			c.result_mfa_method_id IS NOT NULL,
			c.result_secret_ciphertext IS NOT NULL,
			c.result_secret_nonce IS NOT NULL,
			c.result_secret_key_version IS NOT NULL,
			c.result_expires_at IS NOT NULL,
			c.result_attempt_count IS NOT NULL,
			c.result_max_attempts IS NOT NULL,
			c.result_credential_version IS NOT NULL
		FROM auth.load_admin_login_mfa_preauth(
			$1::bytea, $2::bytea, $3::inet
		) AS c
	`,
		preauthTokenHash[:],
		clientBindingHash[:],
		normalizedIP.String(),
	).Scan(
		&result.Status,
		&result.UserID,
		&result.MFAMethodID,
		&result.SecretCiphertext,
		&result.SecretNonce,
		&result.SecretKeyVersion,
		&result.ExpiresAt,
		&result.AttemptCount,
		&result.MaxAttempts,
		&result.CredentialVersion,
		&result.HasUserID,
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
		return adminMFAChallengeLoadResult{}, fmt.Errorf(
			"%w: load login challenge",
			ErrAdminMFAChallengeStoreUnavailable,
		)
	}
	if result.HasExpiresAt {
		result.ExpiresAt = result.ExpiresAt.UTC()
	} else {
		result.ExpiresAt = time.Time{}
	}
	return result, nil
}

func (store *PostgresAdminMFAChallengeStore) recordAdminMFAChallengeFailure(
	ctx context.Context,
	preauthTokenHash [sha256.Size]byte,
	clientBindingHash AdminMFAClientBindingHash,
	requestIP netip.Addr,
) (adminMFAChallengeFailureResult, error) {
	if !usableAdminMFAChallengeStore(store, ctx) {
		return adminMFAChallengeFailureResult{},
			ErrAdminMFAChallengeStoreUnavailable
	}
	normalizedIP, ipValid := normalizeAdminMFARequestIP(requestIP)
	if !validAdminMFAPreauthDigest(preauthTokenHash) ||
		!validAdminMFAClientBindingHash(clientBindingHash) ||
		!ipValid {
		return adminMFAChallengeFailureResult{},
			ErrInvalidAdminMFAChallengeCommand
	}

	var result adminMFAChallengeFailureResult
	err := store.queryer.QueryRow(ctx, `
		SELECT
			c.result_status,
			COALESCE(c.result_attempt_count, 0),
			c.result_attempt_count IS NOT NULL
		FROM auth.record_admin_login_mfa_preauth_failure(
			$1::bytea, $2::bytea, $3::inet
		) AS c
	`,
		preauthTokenHash[:],
		clientBindingHash[:],
		normalizedIP.String(),
	).Scan(
		&result.Status,
		&result.AttemptCount,
		&result.HasAttemptCount,
	)
	if err != nil {
		return adminMFAChallengeFailureResult{}, fmt.Errorf(
			"%w: record login challenge failure",
			ErrAdminMFAChallengeStoreUnavailable,
		)
	}
	return result, nil
}

func (store *PostgresAdminMFAChallengeStore) completeAdminMFALogin(
	ctx context.Context,
	preauthTokenHash [sha256.Size]byte,
	clientBindingHash AdminMFAClientBindingHash,
	timeStep int64,
	requestIP netip.Addr,
	session AdminMFASessionMaterial,
) (adminMFALoginCompleteResult, error) {
	if !usableAdminMFAChallengeStore(store, ctx) {
		return adminMFALoginCompleteResult{},
			ErrAdminMFAChallengeStoreUnavailable
	}
	normalizedIP, ipValid := normalizeAdminMFARequestIP(requestIP)
	if !validAdminMFAPreauthDigest(preauthTokenHash) ||
		!validAdminMFAClientBindingHash(clientBindingHash) ||
		timeStep < 0 ||
		!ipValid ||
		!validAdminMFASessionMaterial(session) {
		return adminMFALoginCompleteResult{},
			ErrInvalidAdminMFAChallengeCommand
	}

	var result adminMFALoginCompleteResult
	err := store.queryer.QueryRow(ctx, `
		SELECT
			c.result_status,
			COALESCE(c.result_user_id::text, ''),
			COALESCE(c.result_credential_version, 0),
			COALESCE(c.result_session_id::text, ''),
			COALESCE(c.result_refresh_token_id::text, ''),
			COALESCE(c.result_mfa_satisfied_at, 'epoch'::timestamptz),
			c.result_user_id IS NOT NULL,
			c.result_credential_version IS NOT NULL,
			c.result_session_id IS NOT NULL,
			c.result_refresh_token_id IS NOT NULL,
			c.result_mfa_satisfied_at IS NOT NULL
		FROM auth.complete_admin_login_mfa_preauth(
			$1::bytea,
			$2::bytea,
			$3::bigint,
			$4::inet,
			$5::uuid,
			$6::uuid,
			$7::uuid,
			$8::bytea,
			$9::bytea,
			$10::bytea,
			$11::timestamptz,
			$12::timestamptz
		) AS c
	`,
		preauthTokenHash[:],
		clientBindingHash[:],
		timeStep,
		normalizedIP.String(),
		session.SessionID,
		session.FamilyID,
		session.RefreshTokenID,
		session.RefreshTokenHash[:],
		session.DeviceFingerprintHash,
		session.UserAgentHash[:],
		session.SessionExpiresAt.UTC(),
		session.RefreshExpiresAt.UTC(),
	).Scan(
		&result.Status,
		&result.UserID,
		&result.CredentialVersion,
		&result.SessionID,
		&result.RefreshTokenID,
		&result.MFASatisfiedAt,
		&result.HasUserID,
		&result.HasCredentialVersion,
		&result.HasSessionID,
		&result.HasRefreshTokenID,
		&result.HasMFASatisfiedAt,
	)
	if err != nil {
		return adminMFALoginCompleteResult{}, fmt.Errorf(
			"%w: complete administrator MFA login",
			ErrAdminMFAChallengeStoreUnavailable,
		)
	}
	if result.HasMFASatisfiedAt {
		result.MFASatisfiedAt = result.MFASatisfiedAt.UTC()
	} else {
		result.MFASatisfiedAt = time.Time{}
	}
	return result, nil
}

func usableAdminMFAChallengeStore(
	store *PostgresAdminMFAChallengeStore,
	ctx context.Context,
) bool {
	return store != nil &&
		!isNilAuthValue(store.queryer) &&
		ctx != nil &&
		ctx.Err() == nil
}
