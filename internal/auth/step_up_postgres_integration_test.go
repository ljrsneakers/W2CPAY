package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

const stepUpIntegrationCredentialVersion = int64(7)

type stepUpIntegrationFixture struct {
	userID      string
	mfaMethodID string
	sessionID   string
	familyID    string
	resourceID  string
	secret      []byte
	manager     *MFASecretManager
}

func TestPostgresAdminStepUpEndToEnd(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_TEST_DATABASE_ADMIN_URL")
	authURL := os.Getenv("W2CPAY_TEST_DATABASE_AUTH_URL")
	redisAddress := os.Getenv("W2CPAY_TEST_REDIS_ADDR")
	if adminURL == "" || authURL == "" || redisAddress == "" {
		t.Skip(
			"W2CPAY_TEST_DATABASE_ADMIN_URL, " +
				"W2CPAY_TEST_DATABASE_AUTH_URL, and " +
				"W2CPAY_TEST_REDIS_ADDR are required",
		)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	adminPool := openStepUpIntegrationPool(t, ctx, adminURL)
	authPool := openStepUpIntegrationPool(t, ctx, authURL)
	requireStepUpIntegrationSchemaAndAuthLogin(t, ctx, adminPool, authPool)

	redisClient := goredis.NewClient(&goredis.Options{
		Addr:         redisAddress,
		DB:           14,
		DialTimeout:  2 * time.Second,
		ReadTimeout:  2 * time.Second,
		WriteTimeout: 2 * time.Second,
	})
	if redisClient.Options().DB != 14 {
		t.Fatalf("step-up integration Redis DB = %d; want 14", redisClient.Options().DB)
	}
	if err := redisClient.Ping(ctx).Err(); err != nil {
		_ = redisClient.Close()
		t.Fatalf("ping step-up integration Redis: %v", err)
	}
	if err := redisClient.FlushDB(ctx).Err(); err != nil {
		_ = redisClient.Close()
		t.Fatalf("clean dedicated step-up integration Redis DB 14: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cleanupCancel()
		if err := redisClient.FlushDB(cleanupCtx).Err(); err != nil {
			t.Errorf("clean dedicated step-up integration Redis DB 14: %v", err)
		}
		if err := redisClient.Close(); err != nil {
			t.Errorf("close step-up integration Redis: %v", err)
		}
	})

	fixture := createStepUpIntegrationFixture(t, ctx, adminPool)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cleanupCancel()
		cleanupStepUpIntegrationFixture(
			t,
			cleanupCtx,
			adminPool,
			fixture.userID,
		)
		fixture.manager.Wipe()
		wipeMFAChallengeBytes(fixture.secret)
	})

	store, err := NewPostgresAdminStepUpStore(authPool)
	if err != nil {
		t.Fatalf("construct PostgreSQL step-up store: %v", err)
	}
	rateLimitStore, err := NewRedisRateLimitScriptStore(redisClient)
	if err != nil {
		t.Fatalf("construct Redis rate-limit store: %v", err)
	}
	rateLimitKey := bytes.Repeat([]byte{0x71}, sha256.Size)
	rateLimitPrefix := "stepup_it_" +
		strings.ReplaceAll(fixture.userID[:18], "-", "")
	limiter, err := NewSlidingWindowRateLimiter(
		rateLimitStore,
		rateLimitKey,
		rateLimitPrefix,
	)
	wipeMFAChallengeBytes(rateLimitKey)
	if err != nil {
		t.Fatalf("construct Redis step-up limiter: %v", err)
	}
	t.Cleanup(limiter.Wipe)

	resolver := AdminMFASecretManagerResolverFunc(
		func(keyVersion int32) (*MFASecretManager, error) {
			if keyVersion != fixture.manager.keyVersion {
				return nil, ErrMFASecretDecryption
			}
			return fixture.manager, nil
		},
	)
	service, err := NewAdminStepUpService(
		store,
		limiter,
		resolver,
		DefaultAdminStepUpOptions(),
	)
	if err != nil {
		t.Fatalf("construct administrator step-up service: %v", err)
	}

	authorization, err := NewAuthorization(
		[]string{"invoice.manual_confirm"},
		[]PermissionGrant{{
			Permission: "invoice.manual_confirm",
			Scope:      PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatalf("construct integration authorization: %v", err)
	}
	principal := AdminRequestPrincipal{
		UserID:        fixture.userID,
		SessionID:     fixture.sessionID,
		Username:      "step-up-integration",
		Email:         "step-up-integration@example.invalid",
		Authorization: authorization,
	}
	rawBodyHash := sha256.Sum256(
		[]byte(`{"reason":"verified integration payment evidence"}`),
	)
	requestHash, err := BuildAdminStepUpRequestHash(
		"invoice.resolve_no_valid_payment",
		"INVOICE",
		fixture.resourceID,
		"POST",
		"/api/admin/v1/invoices/{invoice_no}/actions/resolve-no-valid-payment",
		rawBodyHash,
	)
	if err != nil {
		t.Fatalf("build bound step-up request hash: %v", err)
	}
	binding := AdminStepUpBinding{
		ActionCode:   "invoice.resolve_no_valid_payment",
		ResourceType: "INVOICE",
		ResourceID:   fixture.resourceID,
		RequestHash:  requestHash,
	}
	requestIP := netip.MustParseAddr("192.0.2.216")

	challenge, decision, err := service.Issue(
		ctx,
		principal,
		binding,
		requestIP,
	)
	if err != nil {
		t.Fatalf("issue bound step-up challenge: %v", err)
	}
	if !decision.Allowed || decision.RetryAfter != 0 {
		t.Fatalf("issue rate-limit decision = %#v", decision)
	}
	browserBinding := challenge.BrowserBindingCookieValue()
	if !strings.HasPrefix(
		challenge.ChallengeToken,
		AdminStepUpChallengeTokenPrefix,
	) || !strings.HasPrefix(
		browserBinding,
		AdminStepUpBrowserBindingTokenPrefix,
	) || challenge.ExpiresAt.IsZero() {
		t.Fatalf("invalid issued challenge carrier: %#v", challenge)
	}
	challengeHash, err := HashAdminStepUpChallengeToken(
		challenge.ChallengeToken,
	)
	if err != nil {
		t.Fatalf("hash issued challenge carrier: %v", err)
	}
	browserBindingHash, err := HashAdminStepUpBrowserBindingToken(
		browserBinding,
	)
	if err != nil {
		t.Fatalf("hash issued browser binding: %v", err)
	}
	assertStepUpIntegrationPendingChallenge(
		t,
		ctx,
		adminPool,
		fixture,
		binding,
		challengeHash,
		browserBindingHash,
	)
	assertStepUpIntegrationPlaintextsAbsent(
		t,
		ctx,
		adminPool,
		fixture.userID,
		challenge.ChallengeToken,
		browserBinding,
	)

	totp, err := NewTOTP(TOTPOptions{Window: 1})
	if err != nil {
		t.Fatalf("construct integration TOTP: %v", err)
	}
	correctCode, firstTimeStep, err := totp.Code(fixture.secret)
	if err != nil {
		t.Fatalf("generate integration TOTP: %v", err)
	}
	wrongCode := differentStepUpIntegrationCode(correctCode)
	wrongProof, wrongDecision, err := service.Verify(
		ctx,
		principal,
		challenge.ChallengeToken,
		browserBinding,
		wrongCode,
		requestIP,
	)
	if !errors.Is(err, ErrAdminStepUpRejected) {
		t.Fatalf("wrong TOTP error = %v; want step-up rejected", err)
	}
	if wrongProof != (AdminStepUpProof{}) ||
		!wrongDecision.Allowed ||
		wrongDecision.RetryAfter != 0 {
		t.Fatalf(
			"wrong TOTP proof=%#v decision=%#v",
			wrongProof,
			wrongDecision,
		)
	}
	assertStepUpIntegrationWrongAttempt(
		t,
		ctx,
		adminPool,
		challengeHash,
	)

	proof, verifyDecision, err := service.Verify(
		ctx,
		principal,
		challenge.ChallengeToken,
		browserBinding,
		correctCode,
		requestIP,
	)
	if err != nil {
		t.Fatalf("verify correct TOTP and issue proof: %v", err)
	}
	if !verifyDecision.Allowed || verifyDecision.RetryAfter != 0 ||
		!strings.HasPrefix(proof.ProofToken, AdminStepUpProofTokenPrefix) ||
		proof.ExpiresAt.IsZero() {
		t.Fatalf(
			"invalid proof=%#v decision=%#v",
			proof,
			verifyDecision,
		)
	}
	proofHash, err := HashAdminStepUpProofToken(proof.ProofToken)
	if err != nil {
		t.Fatalf("hash issued proof carrier: %v", err)
	}
	assertStepUpIntegrationCompleted(
		t,
		ctx,
		adminPool,
		fixture,
		binding,
		challengeHash,
		browserBindingHash,
		proofHash,
		firstTimeStep,
		1,
	)
	assertStepUpIntegrationPlaintextsAbsent(
		t,
		ctx,
		adminPool,
		fixture.userID,
		challenge.ChallengeToken,
		browserBinding,
		proof.ProofToken,
	)

	replayedProof, replayDecision, err := service.Verify(
		ctx,
		principal,
		challenge.ChallengeToken,
		browserBinding,
		correctCode,
		requestIP,
	)
	if !errors.Is(err, ErrAdminStepUpRejected) {
		t.Fatalf("repeated verification error = %v; want rejected", err)
	}
	if replayedProof != (AdminStepUpProof{}) ||
		!replayDecision.Allowed ||
		replayDecision.RetryAfter != 0 {
		t.Fatalf(
			"repeated verification proof=%#v decision=%#v",
			replayedProof,
			replayDecision,
		)
	}

	concurrentChallenge, concurrentIssueDecision, err := service.Issue(
		ctx,
		principal,
		binding,
		requestIP,
	)
	if err != nil {
		t.Fatalf("issue concurrent step-up challenge: %v", err)
	}
	if !concurrentIssueDecision.Allowed {
		t.Fatalf(
			"concurrent issue rate-limit decision = %#v",
			concurrentIssueDecision,
		)
	}
	concurrentBinding := concurrentChallenge.BrowserBindingCookieValue()
	concurrentChallengeHash, err := HashAdminStepUpChallengeToken(
		concurrentChallenge.ChallengeToken,
	)
	if err != nil {
		t.Fatalf("hash concurrent challenge: %v", err)
	}
	concurrentCode, concurrentTimeStep, err := totp.CodeAt(
		fixture.secret,
		time.Now().Add(DefaultTOTPPeriod),
	)
	if err != nil {
		t.Fatalf("generate concurrent challenge TOTP: %v", err)
	}
	if concurrentTimeStep == firstTimeStep {
		t.Fatalf(
			"concurrent TOTP timestep %d unexpectedly reused first timestep",
			concurrentTimeStep,
		)
	}

	type concurrentVerification struct {
		proof    AdminStepUpProof
		decision RateLimitDecision
		err      error
	}
	start := make(chan struct{})
	results := make(chan concurrentVerification, 2)
	for range 2 {
		go func() {
			<-start
			resultProof, resultDecision, resultErr := service.Verify(
				ctx,
				principal,
				concurrentChallenge.ChallengeToken,
				concurrentBinding,
				concurrentCode,
				requestIP,
			)
			results <- concurrentVerification{
				proof:    resultProof,
				decision: resultDecision,
				err:      resultErr,
			}
		}()
	}
	close(start)

	successes := 0
	rejections := 0
	concurrentProof := AdminStepUpProof{}
	for range 2 {
		select {
		case result := <-results:
			switch {
			case result.err == nil:
				successes++
				concurrentProof = result.proof
				if !result.decision.Allowed ||
					result.proof.ProofToken == "" {
					t.Fatalf(
						"invalid concurrent success = %#v",
						result,
					)
				}
			case errors.Is(result.err, ErrAdminStepUpRejected):
				rejections++
				if result.proof != (AdminStepUpProof{}) ||
					!result.decision.Allowed {
					t.Fatalf(
						"invalid concurrent rejection = %#v",
						result,
					)
				}
			default:
				t.Fatalf("concurrent verification error: %v", result.err)
			}
		case <-ctx.Done():
			t.Fatalf("concurrent step-up verification timed out: %v", ctx.Err())
		}
	}
	if successes != 1 || rejections != 1 {
		t.Fatalf(
			"concurrent verification successes=%d rejections=%d",
			successes,
			rejections,
		)
	}
	concurrentProofHash, err := HashAdminStepUpProofToken(
		concurrentProof.ProofToken,
	)
	if err != nil {
		t.Fatalf("hash concurrent winning proof: %v", err)
	}
	concurrentBrowserBindingHash, err := HashAdminStepUpBrowserBindingToken(
		concurrentBinding,
	)
	if err != nil {
		t.Fatalf("hash concurrent browser binding: %v", err)
	}
	assertStepUpIntegrationCompleted(
		t,
		ctx,
		adminPool,
		fixture,
		binding,
		concurrentChallengeHash,
		concurrentBrowserBindingHash,
		concurrentProofHash,
		concurrentTimeStep,
		2,
	)
	assertStepUpIntegrationPlaintextsAbsent(
		t,
		ctx,
		adminPool,
		fixture.userID,
		challenge.ChallengeToken,
		browserBinding,
		proof.ProofToken,
		concurrentChallenge.ChallengeToken,
		concurrentBinding,
		concurrentProof.ProofToken,
	)
}

func openStepUpIntegrationPool(
	t *testing.T,
	ctx context.Context,
	databaseURL string,
) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open step-up integration PostgreSQL pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping step-up integration PostgreSQL: %v", err)
	}
	return pool
}

func requireStepUpIntegrationSchemaAndAuthLogin(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	authPool *pgxpool.Pool,
) {
	t.Helper()
	var (
		version int
		dirty   bool
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT version, dirty
		FROM public.schema_migrations
	`).Scan(&version, &dirty); err != nil {
		t.Fatalf("read step-up integration schema version: %v", err)
	}
	if version < 16 || dirty {
		t.Fatalf(
			"step-up integration requires clean schema v16+, got version=%d dirty=%t",
			version,
			dirty,
		)
	}

	var sessionUser, currentUser string
	if err := authPool.QueryRow(ctx, `
		SELECT session_user::text, current_user::text
	`).Scan(&sessionUser, &currentUser); err != nil {
		t.Fatalf("identify step-up Auth database principal: %v", err)
	}
	if sessionUser != "w2cpay_auth_login" ||
		currentUser != "w2cpay_auth_login" {
		t.Fatalf(
			"step-up integration requires real w2cpay_auth_login, "+
				"got session=%q current=%q",
			sessionUser,
			currentUser,
		)
	}
}

func createStepUpIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
) stepUpIntegrationFixture {
	t.Helper()
	fixture := stepUpIntegrationFixture{
		userID:      newStepUpIntegrationUUIDv7(t),
		mfaMethodID: newStepUpIntegrationUUIDv7(t),
		sessionID:   newStepUpIntegrationUUIDv7(t),
		familyID:    newStepUpIntegrationUUIDv7(t),
		resourceID:  newStepUpIntegrationUUIDv7(t),
		secret:      bytes.Repeat([]byte{0x83}, DefaultTOTPSecretSize),
	}
	rootKey := bytes.Repeat([]byte{0x92}, MFASecretEncryptionKeySize)
	manager, err := NewMFASecretManager(rootKey, 17)
	wipeMFAChallengeBytes(rootKey)
	if err != nil {
		wipeMFAChallengeBytes(fixture.secret)
		t.Fatalf("construct integration MFA secret manager: %v", err)
	}
	fixture.manager = manager
	envelope, err := manager.Encrypt(
		fixture.secret,
		MFASecretBinding{
			UserID:      fixture.userID,
			MFAMethodID: fixture.mfaMethodID,
		},
	)
	if err != nil {
		manager.Wipe()
		wipeMFAChallengeBytes(fixture.secret)
		t.Fatalf("encrypt integration TOTP secret: %v", err)
	}
	defer wipeMFAChallengeBytes(envelope.Ciphertext)
	defer wipeMFAChallengeBytes(envelope.Nonce)

	username := "stepup_" + strings.ReplaceAll(fixture.userID[:18], "-", "")
	email := username + "@example.invalid"
	passwordHash := "$argon2id$v=19$m=65536,t=3,p=2$" +
		"c3RlcHVwLWludGVncmF0aW9u" +
		"$c3RlcHVwLWludGVncmF0aW9uLWhhc2g"
	transaction, err := adminPool.Begin(ctx)
	if err != nil {
		manager.Wipe()
		wipeMFAChallengeBytes(fixture.secret)
		t.Fatalf("begin step-up integration fixture: %v", err)
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()
	if _, err := transaction.Exec(ctx, `
		INSERT INTO auth.users (
			id,
			username,
			email,
			password_hash,
			status,
			two_factor_enabled,
			failed_login_count,
			credential_version,
			created_at,
			updated_at
		)
		VALUES (
			$1::uuid,
			$2,
			$3,
			$4,
			'ACTIVE',
			true,
			0,
			$5::bigint,
			statement_timestamp(),
			statement_timestamp()
		)
	`,
		fixture.userID,
		username,
		email,
		passwordHash,
		stepUpIntegrationCredentialVersion,
	); err != nil {
		manager.Wipe()
		wipeMFAChallengeBytes(fixture.secret)
		t.Fatalf("insert step-up integration user: %v", err)
	}
	if _, err := transaction.Exec(ctx, `
		INSERT INTO auth.user_mfa_methods (
			id,
			user_id,
			method_type,
			secret_ciphertext,
			secret_nonce,
			secret_key_version,
			status,
			verified_at,
			created_at,
			updated_at
		)
		VALUES (
			$1::uuid,
			$2::uuid,
			'TOTP',
			$3::bytea,
			$4::bytea,
			$5::integer,
			'ACTIVE',
			statement_timestamp(),
			statement_timestamp(),
			statement_timestamp()
		)
	`,
		fixture.mfaMethodID,
		fixture.userID,
		envelope.Ciphertext,
		envelope.Nonce,
		envelope.KeyVersion,
	); err != nil {
		manager.Wipe()
		wipeMFAChallengeBytes(fixture.secret)
		t.Fatalf("insert step-up integration MFA method: %v", err)
	}
	if _, err := transaction.Exec(ctx, `
		INSERT INTO auth.auth_sessions (
			id,
			user_id,
			family_id,
			status,
			created_ip,
			last_seen_ip,
			user_agent_hash,
			mfa_satisfied_at,
			expires_at,
			created_at,
			updated_at
		)
		VALUES (
			$1::uuid,
			$2::uuid,
			$3::uuid,
			'ACTIVE',
			'192.0.2.216',
			'192.0.2.216',
			decode(repeat('a5', 32), 'hex'),
			statement_timestamp(),
			statement_timestamp() + interval '2 hours',
			statement_timestamp(),
			statement_timestamp()
		)
	`, fixture.sessionID, fixture.userID, fixture.familyID); err != nil {
		manager.Wipe()
		wipeMFAChallengeBytes(fixture.secret)
		t.Fatalf("insert credential-bound step-up Session: %v", err)
	}
	if err := transaction.Commit(ctx); err != nil {
		manager.Wipe()
		wipeMFAChallengeBytes(fixture.secret)
		t.Fatalf("commit step-up integration fixture: %v", err)
	}

	var sessionCredentialVersion int64
	if err := adminPool.QueryRow(ctx, `
		SELECT credential_version
		FROM auth.auth_sessions
		WHERE id = $1::uuid
	`, fixture.sessionID).Scan(&sessionCredentialVersion); err != nil {
		t.Fatalf("read credential-bound integration Session: %v", err)
	}
	if sessionCredentialVersion != stepUpIntegrationCredentialVersion {
		t.Fatalf(
			"integration Session credential version=%d; want %d",
			sessionCredentialVersion,
			stepUpIntegrationCredentialVersion,
		)
	}
	return fixture
}

func assertStepUpIntegrationPendingChallenge(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	fixture stepUpIntegrationFixture,
	binding AdminStepUpBinding,
	challengeHash [sha256.Size]byte,
	browserBindingHash [sha256.Size]byte,
) {
	t.Helper()
	var (
		userID                   string
		sessionID                string
		mfaMethodID              string
		purpose                  string
		actionCode               string
		resourceType             string
		resourceID               string
		status                   string
		attemptCount             int
		maxAttempts              int
		credentialVersion        int64
		storedRequestHash        []byte
		storedChallengeHash      []byte
		storedBrowserBindingHash []byte
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT
			user_id::text,
			session_id::text,
			mfa_method_id::text,
			purpose,
			action_code,
			resource_type,
			resource_id::text,
			status,
			attempt_count,
			max_attempts,
			credential_version,
			request_hash,
			preauth_token_hash,
			client_binding_hash
		FROM auth.mfa_challenges
		WHERE preauth_token_hash = $1::bytea
	`, challengeHash[:]).Scan(
		&userID,
		&sessionID,
		&mfaMethodID,
		&purpose,
		&actionCode,
		&resourceType,
		&resourceID,
		&status,
		&attemptCount,
		&maxAttempts,
		&credentialVersion,
		&storedRequestHash,
		&storedChallengeHash,
		&storedBrowserBindingHash,
	); err != nil {
		t.Fatalf("read persisted step-up challenge: %v", err)
	}
	if userID != fixture.userID ||
		sessionID != fixture.sessionID ||
		mfaMethodID != fixture.mfaMethodID ||
		purpose != "STEP_UP" ||
		actionCode != binding.ActionCode ||
		resourceType != binding.ResourceType ||
		resourceID != binding.ResourceID ||
		status != "PENDING" ||
		attemptCount != 0 ||
		maxAttempts != DefaultAdminStepUpMaxAttempts ||
		credentialVersion != stepUpIntegrationCredentialVersion ||
		!bytes.Equal(storedRequestHash, binding.RequestHash[:]) ||
		!bytes.Equal(storedChallengeHash, challengeHash[:]) ||
		!bytes.Equal(storedBrowserBindingHash, browserBindingHash[:]) {
		t.Fatalf(
			"unexpected persisted pending step-up state: "+
				"user=%s session=%s method=%s purpose=%s action=%s "+
				"resource=%s/%s status=%s attempts=%d/%d credential=%d",
			userID,
			sessionID,
			mfaMethodID,
			purpose,
			actionCode,
			resourceType,
			resourceID,
			status,
			attemptCount,
			maxAttempts,
			credentialVersion,
		)
	}
}

func assertStepUpIntegrationWrongAttempt(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	challengeHash [sha256.Size]byte,
) {
	t.Helper()
	var (
		status       string
		attemptCount int
		grantCount   int
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT
			challenge.status,
			challenge.attempt_count,
			(
				SELECT count(*)::integer
				FROM auth.admin_step_up_grants AS step_grant
				WHERE step_grant.challenge_id = challenge.id
			)
		FROM auth.mfa_challenges AS challenge
		WHERE challenge.preauth_token_hash = $1::bytea
	`, challengeHash[:]).Scan(
		&status,
		&attemptCount,
		&grantCount,
	); err != nil {
		t.Fatalf("read wrong-TOTP step-up state: %v", err)
	}
	if status != "PENDING" || attemptCount != 1 || grantCount != 0 {
		t.Fatalf(
			"wrong-TOTP state status=%s attempts=%d grants=%d",
			status,
			attemptCount,
			grantCount,
		)
	}
}

func assertStepUpIntegrationCompleted(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	fixture stepUpIntegrationFixture,
	binding AdminStepUpBinding,
	challengeHash [sha256.Size]byte,
	browserBindingHash [sha256.Size]byte,
	proofHash [sha256.Size]byte,
	timeStep int64,
	totalGrantCount int,
) {
	t.Helper()
	var (
		challengeStatus          string
		challengeConsumedAt      time.Time
		grantStatus              string
		grantUserID              string
		grantSessionID           string
		grantMethodID            string
		grantActionCode          string
		grantResourceType        string
		grantResourceID          string
		grantCredentialVersion   int64
		storedRequestHash        []byte
		storedGrantHash          []byte
		storedBrowserBindingHash []byte
		usedTimestepCount        int
		grantsForChallenge       int
		allGrantCount            int
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT
			challenge.status,
			challenge.consumed_at,
			step_grant.status,
			step_grant.user_id::text,
			step_grant.session_id::text,
			step_grant.mfa_method_id::text,
			step_grant.action_code,
			step_grant.resource_type,
			step_grant.resource_id::text,
			step_grant.credential_version,
			step_grant.request_hash,
			step_grant.grant_token_hash,
			step_grant.client_binding_hash,
			(
				SELECT count(*)::integer
				FROM auth.mfa_used_timesteps AS used
				WHERE used.user_id = challenge.user_id
				  AND used.mfa_method_id = challenge.mfa_method_id
				  AND used.totp_time_step = $2::bigint
				  AND used.challenge_id = challenge.id
			),
			(
				SELECT count(*)::integer
				FROM auth.admin_step_up_grants AS same_grant
				WHERE same_grant.challenge_id = challenge.id
			),
			(
				SELECT count(*)::integer
				FROM auth.admin_step_up_grants AS all_grants
				WHERE all_grants.user_id = challenge.user_id
			)
		FROM auth.mfa_challenges AS challenge
		JOIN auth.admin_step_up_grants AS step_grant
		  ON step_grant.challenge_id = challenge.id
		WHERE challenge.preauth_token_hash = $1::bytea
	`, challengeHash[:], timeStep).Scan(
		&challengeStatus,
		&challengeConsumedAt,
		&grantStatus,
		&grantUserID,
		&grantSessionID,
		&grantMethodID,
		&grantActionCode,
		&grantResourceType,
		&grantResourceID,
		&grantCredentialVersion,
		&storedRequestHash,
		&storedGrantHash,
		&storedBrowserBindingHash,
		&usedTimestepCount,
		&grantsForChallenge,
		&allGrantCount,
	); err != nil {
		t.Fatalf("read completed step-up transaction: %v", err)
	}
	if challengeStatus != "CONSUMED" ||
		challengeConsumedAt.IsZero() ||
		grantStatus != "ACTIVE" ||
		grantUserID != fixture.userID ||
		grantSessionID != fixture.sessionID ||
		grantMethodID != fixture.mfaMethodID ||
		grantActionCode != binding.ActionCode ||
		grantResourceType != binding.ResourceType ||
		grantResourceID != binding.ResourceID ||
		grantCredentialVersion != stepUpIntegrationCredentialVersion ||
		!bytes.Equal(storedRequestHash, binding.RequestHash[:]) ||
		!bytes.Equal(storedGrantHash, proofHash[:]) ||
		!bytes.Equal(storedBrowserBindingHash, browserBindingHash[:]) ||
		usedTimestepCount != 1 ||
		grantsForChallenge != 1 ||
		allGrantCount != totalGrantCount {
		t.Fatalf(
			"unexpected completed step-up state: "+
				"challenge=%s grant=%s user=%s session=%s method=%s "+
				"action=%s resource=%s/%s credential=%d "+
				"timestep=%d same_grants=%d all_grants=%d",
			challengeStatus,
			grantStatus,
			grantUserID,
			grantSessionID,
			grantMethodID,
			grantActionCode,
			grantResourceType,
			grantResourceID,
			grantCredentialVersion,
			usedTimestepCount,
			grantsForChallenge,
			allGrantCount,
		)
	}
}

func assertStepUpIntegrationPlaintextsAbsent(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
	plaintexts ...string,
) {
	t.Helper()
	rows, err := adminPool.Query(ctx, `
		SELECT preauth_token_hash, client_binding_hash, request_hash
		FROM auth.mfa_challenges
		WHERE user_id = $1::uuid
		UNION ALL
		SELECT grant_token_hash, client_binding_hash, request_hash
		FROM auth.admin_step_up_grants
		WHERE user_id = $1::uuid
	`, userID)
	if err != nil {
		t.Fatalf("read persisted step-up digests: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var digests [3][]byte
		if err := rows.Scan(&digests[0], &digests[1], &digests[2]); err != nil {
			t.Fatalf("scan persisted step-up digests: %v", err)
		}
		for _, digest := range digests {
			if len(digest) != sha256.Size {
				t.Fatalf("persisted step-up digest length=%d; want 32", len(digest))
			}
			for _, plaintext := range plaintexts {
				if bytes.Equal(digest, []byte(plaintext)) ||
					bytes.Contains(digest, []byte(plaintext)) {
					t.Fatalf("plaintext step-up carrier was persisted")
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate persisted step-up digests: %v", err)
	}
}

func cleanupStepUpIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
) {
	t.Helper()
	transaction, err := adminPool.Begin(ctx)
	if err != nil {
		t.Errorf("begin step-up integration cleanup: %v", err)
		return
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()
	statements := []string{
		`DELETE FROM auth.admin_step_up_grants WHERE user_id = $1::uuid`,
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
		if _, err := transaction.Exec(ctx, statement, userID); err != nil {
			t.Errorf("clean step-up integration fixture: %v", err)
			return
		}
	}
	if err := transaction.Commit(ctx); err != nil {
		t.Errorf("commit step-up integration cleanup: %v", err)
	}
}

func newStepUpIntegrationUUIDv7(t *testing.T) string {
	t.Helper()
	value, err := id.NewUUIDv7()
	if err != nil {
		t.Fatalf("generate step-up integration UUIDv7: %v", err)
	}
	return value
}

func differentStepUpIntegrationCode(code string) string {
	replacement := byte('0')
	if code[0] == '0' {
		replacement = '1'
	}
	return string(append([]byte{replacement}, code[1:]...))
}
