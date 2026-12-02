package auth

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

func TestPostgresAdminRefreshByHashConcurrentReplay(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_TEST_DATABASE_ADMIN_URL")
	authURL := os.Getenv("W2CPAY_TEST_DATABASE_AUTH_URL")
	if adminURL == "" || authURL == "" {
		t.Skip("PostgreSQL integration URLs are not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminPool := openAdminRefreshIntegrationPool(t, ctx, adminURL)
	authPool := openAdminRefreshIntegrationPool(t, ctx, authURL)
	store, err := NewPostgresAdminSessionStore(authPool)
	if err != nil {
		t.Fatal(err)
	}

	fixture := createAdminRefreshIntegrationFixture(t, ctx, adminPool)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cleanupCancel()
		cleanupAdminRefreshIntegrationFixture(
			t,
			cleanupCtx,
			adminPool,
			fixture.userID,
		)
	})

	firstInput := newAdminRefreshIntegrationRotation(t, fixture.presentedHash)
	secondInput := newAdminRefreshIntegrationRotation(t, fixture.presentedHash)
	start := make(chan struct{})
	type result struct {
		rotation AdminRefreshRotation
		err      error
	}
	results := make(chan result, 2)
	for _, input := range []RotateAdminRefreshByHashInput{firstInput, secondInput} {
		input := input
		go func() {
			<-start
			rotation, rotateErr := store.RotateRefreshByHash(ctx, input)
			results <- result{rotation: rotation, err: rotateErr}
		}()
	}
	close(start)

	statuses := make([]string, 0, 2)
	for range 2 {
		outcome := <-results
		if outcome.err != nil {
			t.Fatalf("concurrent refresh: %v", outcome.err)
		}
		statuses = append(statuses, outcome.rotation.Status)
		if outcome.rotation.Status == AdminSessionRotateRotated {
			if outcome.rotation.UserID != fixture.userID ||
				outcome.rotation.SessionID != fixture.sessionID ||
				outcome.rotation.FamilyID != fixture.familyID ||
				outcome.rotation.RefreshExpiresAt.IsZero() ||
				outcome.rotation.RefreshExpiresAt.Location() != time.UTC ||
				outcome.rotation.RefreshExpiresAt.Nanosecond() != 0 ||
				outcome.rotation.RefreshExpiresAt.After(fixture.sessionExpiresAt) {
				t.Fatalf("invalid authoritative rotation: %#v", outcome.rotation)
			}
		}
	}
	sort.Strings(statuses)
	wantStatuses := []string{
		AdminSessionRotateReuseDetected,
		AdminSessionRotateRotated,
	}
	if statuses[0] != wantStatuses[0] || statuses[1] != wantStatuses[1] {
		t.Fatalf("concurrent statuses = %v; want %v", statuses, wantStatuses)
	}

	var (
		sessionStatus string
		activeTokens  int
		reuseEvents   int
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT
			s.status,
			COUNT(*) FILTER (WHERE t.status = 'ACTIVE')::integer,
			(
				SELECT COUNT(*)::integer
				FROM auth.auth_security_events AS e
				WHERE e.session_id = s.id
				  AND e.event_type = 'auth.refresh_token.reuse_detected'
			)
		FROM auth.auth_sessions AS s
		JOIN auth.auth_refresh_tokens AS t
		  ON t.session_id = s.id
		WHERE s.id = $1::uuid
		GROUP BY s.id, s.status
	`, fixture.sessionID).Scan(
		&sessionStatus,
		&activeTokens,
		&reuseEvents,
	); err != nil {
		t.Fatalf("read concurrent refresh outcome: %v", err)
	}
	if sessionStatus != "COMPROMISED" ||
		activeTokens != 0 ||
		reuseEvents != 1 {
		t.Fatalf(
			"session=%s active=%d reuse_events=%d",
			sessionStatus,
			activeTokens,
			reuseEvents,
		)
	}
}

func TestPostgresAdminRefreshAndHashLogoutUseCompatibleLockOrder(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_TEST_DATABASE_ADMIN_URL")
	authURL := os.Getenv("W2CPAY_TEST_DATABASE_AUTH_URL")
	if adminURL == "" || authURL == "" {
		t.Skip("PostgreSQL integration URLs are not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adminPool := openAdminRefreshIntegrationPool(t, ctx, adminURL)
	authPool := openAdminRefreshIntegrationPool(t, ctx, authURL)
	store, err := NewPostgresAdminSessionStore(authPool)
	if err != nil {
		t.Fatal(err)
	}
	fixture := createAdminRefreshIntegrationFixture(t, ctx, adminPool)
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cleanupCancel()
		cleanupAdminRefreshIntegrationFixture(
			t,
			cleanupCtx,
			adminPool,
			fixture.userID,
		)
	})

	start := make(chan struct{})
	rotationResults := make(chan AdminRefreshRotation, 1)
	revokeResults := make(chan AdminSessionHashLogoutResult, 1)
	errors := make(chan error, 2)
	rotationInput := newAdminRefreshIntegrationRotation(
		t,
		fixture.presentedHash,
	)
	go func() {
		<-start
		rotation, rotateErr := store.RotateRefreshByHash(
			ctx,
			rotationInput,
		)
		if rotateErr != nil {
			errors <- rotateErr
			return
		}
		rotationResults <- rotation
	}()
	go func() {
		<-start
		result, revokeErr := store.RevokeByRefreshHash(
			ctx,
			RevokeAdminSessionByRefreshHashInput{
				PresentedTokenHash: fixture.presentedHash,
				RequestIP:          netip.MustParseAddr("192.0.2.12"),
				UserAgentHash:      [32]byte{0x62},
			},
		)
		if revokeErr != nil {
			errors <- revokeErr
			return
		}
		revokeResults <- result
	}()
	close(start)

	var rotation AdminRefreshRotation
	var revoked AdminSessionHashLogoutResult
	for rotation.Status == "" || revoked.Status == "" {
		select {
		case err := <-errors:
			t.Fatalf("refresh/revoke race: %v", err)
		case rotation = <-rotationResults:
		case revoked = <-revokeResults:
		case <-ctx.Done():
			t.Fatalf("refresh/revoke race timed out: %v", ctx.Err())
		}
	}
	if rotation.Status != AdminSessionRotateRotated &&
		rotation.Status != AdminSessionRotateReuseDetected {
		t.Fatalf("rotation status = %s", rotation.Status)
	}
	if revoked.Status != AdminSessionRevokeRevoked {
		t.Fatalf("revoke status = %s", revoked.Status)
	}

	var (
		sessionStatus string
		activeTokens  int
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT
			s.status,
			COUNT(*) FILTER (WHERE t.status = 'ACTIVE')::integer
		FROM auth.auth_sessions AS s
		JOIN auth.auth_refresh_tokens AS t
		  ON t.session_id = s.id
		WHERE s.id = $1::uuid
		GROUP BY s.id, s.status
	`, fixture.sessionID).Scan(&sessionStatus, &activeTokens); err != nil {
		t.Fatalf("read refresh/revoke outcome: %v", err)
	}
	if (sessionStatus != "REVOKED" && sessionStatus != "COMPROMISED") ||
		activeTokens != 0 {
		t.Fatalf("session=%s active=%d", sessionStatus, activeTokens)
	}
	retry, err := store.RevokeByRefreshHash(
		ctx,
		RevokeAdminSessionByRefreshHashInput{
			PresentedTokenHash: fixture.presentedHash,
			RequestIP:          netip.MustParseAddr("192.0.2.13"),
			UserAgentHash:      [32]byte{0x63},
		},
	)
	if err != nil {
		t.Fatalf("idempotent hash logout retry: %v", err)
	}
	if retry.Status != AdminSessionRevokeAlreadyRevoked &&
		retry.Status != AdminSessionRevokeAlreadyCompromised {
		t.Fatalf("idempotent hash logout status = %s", retry.Status)
	}
}

type adminRefreshIntegrationFixture struct {
	userID           string
	sessionID        string
	familyID         string
	presentedHash    [32]byte
	sessionExpiresAt time.Time
}

func openAdminRefreshIntegrationPool(
	t *testing.T,
	ctx context.Context,
	databaseURL string,
) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open PostgreSQL integration pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping PostgreSQL integration pool: %v", err)
	}
	return pool
}

func createAdminRefreshIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
) adminRefreshIntegrationFixture {
	t.Helper()
	userID := newAdminRefreshIntegrationID(t)
	sessionID := newAdminRefreshIntegrationID(t)
	familyID := newAdminRefreshIntegrationID(t)
	refreshTokenID := newAdminRefreshIntegrationID(t)
	_, presentedHash, err := GenerateRefreshTokenWithEntropy(
		bytes.NewReader(bytes.Repeat([]byte{0x41}, RefreshTokenEntropySize)),
	)
	if err != nil {
		t.Fatal(err)
	}
	username := "refresh_" + userID[:16]
	email := username + "@example.invalid"
	passwordHash := "$argon2id$v=19$m=65536,t=3,p=2$" +
		"YWRtaW4taW50ZWdyYXRpb24$" +
		"YWRtaW4taW50ZWdyYXRpb24taGFzaC1ieXRlcw"

	var sessionExpiresAt time.Time
	err = adminPool.QueryRow(ctx, `
		WITH inserted_user AS (
			INSERT INTO auth.users (
				id, username, email, password_hash, status, two_factor_enabled
			)
			VALUES ($1::uuid, $2, $3, $4, 'ACTIVE', true)
			RETURNING id
		),
		inserted_session AS (
			INSERT INTO auth.auth_sessions (
				id, user_id, family_id, status, created_ip, last_seen_ip,
				user_agent_hash, mfa_satisfied_at, expires_at
			)
			SELECT
				$5::uuid,
				inserted_user.id,
				$6::uuid,
				'ACTIVE',
				'192.0.2.10',
				'192.0.2.10',
				decode(repeat('51', 32), 'hex'),
				statement_timestamp(),
				date_trunc(
					'second',
					statement_timestamp() + interval '2 hours'
				)
			FROM inserted_user
			RETURNING id, family_id, expires_at
		),
		inserted_token AS (
			INSERT INTO auth.auth_refresh_tokens (
				id, session_id, family_id, token_hash, status, expires_at
			)
			SELECT
				$7::uuid,
				inserted_session.id,
				inserted_session.family_id,
				$8::bytea,
				'ACTIVE',
				inserted_session.expires_at
			FROM inserted_session
		)
		SELECT expires_at
		FROM inserted_session
	`, userID, username, email, passwordHash, sessionID, familyID,
		refreshTokenID, presentedHash[:]).Scan(&sessionExpiresAt)
	if err != nil {
		t.Fatalf("create refresh integration fixture: %v", err)
	}
	return adminRefreshIntegrationFixture{
		userID:           userID,
		sessionID:        sessionID,
		familyID:         familyID,
		presentedHash:    presentedHash,
		sessionExpiresAt: sessionExpiresAt.UTC(),
	}
}

func cleanupAdminRefreshIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
) {
	t.Helper()
	transaction, err := adminPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin refresh integration cleanup: %v", err)
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()
	statements := []string{
		`DELETE FROM auth.auth_security_events WHERE user_id = $1::uuid`,
		`DELETE FROM auth.auth_refresh_tokens
		 WHERE session_id IN (
			SELECT id FROM auth.auth_sessions WHERE user_id = $1::uuid
		 )`,
		`DELETE FROM auth.auth_sessions WHERE user_id = $1::uuid`,
		`DELETE FROM auth.users WHERE id = $1::uuid`,
	}
	for _, statement := range statements {
		if _, err := transaction.Exec(ctx, statement, userID); err != nil {
			t.Fatalf("cleanup refresh integration fixture: %v", err)
		}
	}
	if err := transaction.Commit(ctx); err != nil {
		t.Fatalf("commit refresh integration cleanup: %v", err)
	}
}

func newAdminRefreshIntegrationRotation(
	t *testing.T,
	presentedHash [32]byte,
) RotateAdminRefreshByHashInput {
	t.Helper()
	_, newHash, err := GenerateRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	return RotateAdminRefreshByHashInput{
		PresentedTokenHash:  presentedHash,
		NewRefreshTokenID:   newAdminRefreshIntegrationID(t),
		NewRefreshTokenHash: newHash,
		NewRefreshExpiresAt: time.Now().UTC().Add(4 * time.Hour),
		RequestIP:           netip.MustParseAddr("192.0.2.11"),
		UserAgentHash:       [32]byte{0x61},
	}
}

func newAdminRefreshIntegrationID(t *testing.T) string {
	t.Helper()
	value, err := id.NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	return value
}
