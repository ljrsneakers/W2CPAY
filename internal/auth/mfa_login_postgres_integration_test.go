package auth

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	integrationMFAUserID     = "019fa831-1234-7123-8123-1234567890ab"
	integrationMFAMethodID   = "019fa832-1234-7123-8123-1234567890ab"
	integrationMFASessionID  = "019fa833-1234-7123-8123-1234567890ab"
	integrationMFAFamilyID   = "019fa834-1234-7123-8123-1234567890ab"
	integrationMFARefreshID  = "019fa835-1234-7123-8123-1234567890ab"
	integrationMFAReplaySID  = "019fa836-1234-7123-8123-1234567890ab"
	integrationMFAReplayFID  = "019fa837-1234-7123-8123-1234567890ab"
	integrationMFAReplayRTID = "019fa838-1234-7123-8123-1234567890ab"
)

func TestPostgresAdminMFALoginEndToEnd(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_TEST_DATABASE_ADMIN_URL")
	authURL := os.Getenv("W2CPAY_TEST_DATABASE_AUTH_URL")
	if adminURL == "" || authURL == "" {
		t.Skip("PostgreSQL integration URLs are not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminPool, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		t.Fatalf("admin pool: %v", err)
	}
	t.Cleanup(adminPool.Close)
	authPool, err := pgxpool.New(ctx, authURL)
	if err != nil {
		t.Fatalf("auth pool: %v", err)
	}
	t.Cleanup(authPool.Close)
	if err := adminPool.Ping(ctx); err != nil {
		t.Fatalf("admin ping: %v", err)
	}
	if err := authPool.Ping(ctx); err != nil {
		t.Fatalf("auth ping: %v", err)
	}
	var authSessionUser, authCurrentUser string
	if err := authPool.QueryRow(
		ctx,
		`SELECT session_user::text, current_user::text`,
	).Scan(&authSessionUser, &authCurrentUser); err != nil {
		t.Fatalf("identify auth database principal: %v", err)
	}
	if authSessionUser != "w2cpay_auth_login" ||
		authCurrentUser != "w2cpay_auth_login" {
		t.Fatalf(
			"integration test requires real w2cpay_auth_login, got session=%q current=%q",
			authSessionUser,
			authCurrentUser,
		)
	}

	cleanupIntegrationMFAFixture(t, ctx, adminPool)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cleanupCancel()
		cleanupIntegrationMFAFixture(t, cleanupCtx, adminPool)
	})

	rootKey := bytes.Repeat([]byte{0xa1}, MFASecretEncryptionKeySize)
	manager, err := NewMFASecretManager(rootKey, 11)
	wipeMFAChallengeBytes(rootKey)
	if err != nil {
		t.Fatalf("secret manager: %v", err)
	}
	defer manager.Wipe()
	secret := bytes.Repeat([]byte{0xb2}, DefaultTOTPSecretSize)
	defer wipeMFAChallengeBytes(secret)
	envelope, err := manager.Encrypt(secret, MFASecretBinding{
		UserID:      integrationMFAUserID,
		MFAMethodID: integrationMFAMethodID,
	})
	if err != nil {
		t.Fatalf("encrypt MFA secret: %v", err)
	}

	seedTx, err := adminPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin seed transaction: %v", err)
	}
	defer func() { _ = seedTx.Rollback(context.Background()) }()
	if _, err := seedTx.Exec(ctx, `
		INSERT INTO auth.users (
			id, username, email, password_hash, status, two_factor_enabled,
			failed_login_count, locked_until, created_at, updated_at
		)
		VALUES (
			$1::uuid, 'integration-mfa-admin',
			'integration-mfa-admin@example.invalid',
			'$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
			'ACTIVE', true, 2, NULL, clock_timestamp(), clock_timestamp()
		)
	`, integrationMFAUserID); err != nil {
		t.Fatalf("seed MFA user: %v", err)
	}
	if _, err := seedTx.Exec(ctx, `
		INSERT INTO auth.user_mfa_methods (
			id, user_id, method_type, secret_ciphertext, secret_nonce,
			secret_key_version, status, verified_at, created_at, updated_at
		)
		VALUES (
			$2::uuid, $1::uuid, 'TOTP', $3::bytea, $4::bytea, $5::integer,
			'ACTIVE', clock_timestamp(), clock_timestamp(), clock_timestamp()
		)
	`,
		integrationMFAUserID,
		integrationMFAMethodID,
		envelope.Ciphertext,
		envelope.Nonce,
		envelope.KeyVersion,
	); err != nil {
		t.Fatalf("seed MFA method: %v", err)
	}
	if err := seedTx.Commit(ctx); err != nil {
		t.Fatalf("commit MFA fixture: %v", err)
	}
	wipeMFAChallengeBytes(envelope.Ciphertext)
	wipeMFAChallengeBytes(envelope.Nonce)

	store, err := NewPostgresAdminMFAChallengeStore(authPool)
	if err != nil {
		t.Fatalf("challenge store: %v", err)
	}
	limiter := allowAdminMFARateLimiter{}
	resolver := AdminMFASecretManagerResolverFunc(
		func(keyVersion int32) (*MFASecretManager, error) {
			if keyVersion != 11 {
				return nil, ErrMFASecretDecryption
			}
			return manager, nil
		},
	)
	service, err := NewAdminMFAChallengeService(
		store,
		limiter,
		resolver,
		DefaultAdminMFAChallengeOptions(),
	)
	if err != nil {
		t.Fatalf("challenge service: %v", err)
	}
	challenge, err := service.IssueFromPasswordAuthentication(
		ctx,
		AdminPasswordAuthentication{
			UserID:            integrationMFAUserID,
			CredentialVersion: 1,
			Stage:             AdminPasswordStageTOTPRequired,
		},
		netip.MustParseAddr("192.0.2.131"),
	)
	if err != nil {
		t.Fatalf("issue challenge: %v", err)
	}
	totp, err := NewTOTP(TOTPOptions{Window: 1})
	if err != nil {
		t.Fatalf("totp: %v", err)
	}
	code, _, err := totp.Code(secret)
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}

	coordinator, err := NewPostgresAdminMFALoginCoordinator(
		authPool,
		limiter,
		resolver,
		DefaultAdminMFAChallengeOptions(),
		DefaultAdminMFALoginCoordinatorOptions(),
	)
	if err != nil {
		t.Fatalf("coordinator: %v", err)
	}
	var refreshHash [32]byte
	var userAgentHash [32]byte
	for index := range refreshHash {
		refreshHash[index] = 0xc3
		userAgentHash[index] = 0xd4
	}
	now := time.Now().UTC()
	inputs := []CompleteAdminMFALoginInput{
		{
			PreauthToken:       challenge.PreauthToken,
			ClientBindingToken: challenge.ClientBindingCookieValue(),
			Code:               code,
			RequestIP:          netip.MustParseAddr("192.0.2.131"),
			Session: AdminMFASessionMaterial{
				SessionID:        integrationMFASessionID,
				FamilyID:         integrationMFAFamilyID,
				RefreshTokenID:   integrationMFARefreshID,
				RefreshTokenHash: refreshHash,
				UserAgentHash:    userAgentHash,
				SessionExpiresAt: now.Add(2 * time.Hour),
				RefreshExpiresAt: now.Add(time.Hour),
			},
		},
		{
			PreauthToken:       challenge.PreauthToken,
			ClientBindingToken: challenge.ClientBindingCookieValue(),
			Code:               code,
			RequestIP:          netip.MustParseAddr("192.0.2.131"),
			Session: AdminMFASessionMaterial{
				SessionID:        integrationMFAReplaySID,
				FamilyID:         integrationMFAReplayFID,
				RefreshTokenID:   integrationMFAReplayRTID,
				RefreshTokenHash: refreshHash,
				UserAgentHash:    userAgentHash,
				SessionExpiresAt: now.Add(2 * time.Hour),
				RefreshExpiresAt: now.Add(time.Hour),
			},
		},
	}
	type concurrentResult struct {
		completion AdminMFALoginCompletion
		err        error
	}
	start := make(chan struct{})
	results := make(chan concurrentResult, len(inputs))
	for _, input := range inputs {
		input := input
		go func() {
			<-start
			completion, _, completionErr := coordinator.Complete(ctx, input)
			results <- concurrentResult{
				completion: completion,
				err:        completionErr,
			}
		}()
	}
	close(start)
	successCount := 0
	rejectedCount := 0
	winningSessionID := ""
	for range inputs {
		result := <-results
		switch {
		case result.err == nil:
			successCount++
			winningSessionID = result.completion.SessionID
			if result.completion.UserID != integrationMFAUserID {
				t.Fatalf("wrong authenticated user: %#v", result.completion)
			}
		case errors.Is(result.err, ErrAdminMFAChallengeRejected):
			rejectedCount++
		default:
			t.Fatalf("concurrent completion error=%v", result.err)
		}
	}
	if successCount != 1 ||
		rejectedCount != 1 ||
		(winningSessionID != integrationMFASessionID &&
			winningSessionID != integrationMFAReplaySID) {
		t.Fatalf(
			"concurrent result success=%d rejected=%d winner=%q",
			successCount,
			rejectedCount,
			winningSessionID,
		)
	}

	var (
		sessionCount     int
		boundChallenge   int
		failedLoginCount int
		lastLoginIP      string
	)
	preauthHash, err := HashAdminMFAPreauthToken(challenge.PreauthToken)
	if err != nil {
		t.Fatalf("hash issued pre-auth token: %v", err)
	}
	if err := adminPool.QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM auth.auth_sessions
			 WHERE user_id = $1::uuid AND status = 'ACTIVE'),
			(SELECT count(*) FROM auth.mfa_challenges
			 WHERE preauth_token_hash = $2::bytea
			   AND session_id = $3::uuid
			   AND status = 'CONSUMED'),
			u.failed_login_count,
			COALESCE(host(u.last_login_ip), '')
		FROM auth.users AS u
		WHERE u.id = $1::uuid
	`,
		integrationMFAUserID,
		preauthHash[:],
		winningSessionID,
	).Scan(
		&sessionCount,
		&boundChallenge,
		&failedLoginCount,
		&lastLoginIP,
	); err != nil {
		t.Fatalf("verify persisted login: %v", err)
	}
	if sessionCount != 1 ||
		boundChallenge != 1 ||
		failedLoginCount != 0 ||
		lastLoginIP != "192.0.2.131" {
		t.Fatalf(
			"unexpected persisted state sessions=%d challenge=%d failures=%d ip=%q",
			sessionCount,
			boundChallenge,
			failedLoginCount,
			lastLoginIP,
		)
	}
}

type allowAdminMFARateLimiter struct{}

func (allowAdminMFARateLimiter) Check(
	context.Context,
	...RateLimitPolicy,
) (RateLimitDecision, error) {
	return RateLimitDecision{Allowed: true}, nil
}

func cleanupIntegrationMFAFixture(
	t *testing.T,
	ctx context.Context,
	pool *pgxpool.Pool,
) {
	t.Helper()
	transaction, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin MFA integration cleanup: %v", err)
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()
	statements := []string{
		`DELETE FROM auth.auth_security_events WHERE user_id = $1::uuid`,
		`DELETE FROM auth.mfa_used_timesteps WHERE user_id = $1::uuid`,
		`DELETE FROM auth.auth_refresh_tokens
		 WHERE session_id IN (
			SELECT id FROM auth.auth_sessions WHERE user_id = $1::uuid
		 )`,
		`DELETE FROM auth.mfa_challenges WHERE user_id = $1::uuid`,
		`DELETE FROM auth.auth_sessions WHERE user_id = $1::uuid`,
		`DELETE FROM auth.user_mfa_methods WHERE user_id = $1::uuid`,
		`DELETE FROM auth.users WHERE id = $1::uuid`,
	}
	for _, statement := range statements {
		if _, err := transaction.Exec(
			ctx,
			statement,
			integrationMFAUserID,
		); err != nil {
			t.Fatalf("cleanup MFA integration fixture: %v", err)
		}
	}
	if err := transaction.Commit(ctx); err != nil {
		t.Fatalf("commit MFA integration cleanup: %v", err)
	}
}
