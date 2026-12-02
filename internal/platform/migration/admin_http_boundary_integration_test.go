package migration

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAdminHTTPAuthBoundaryMigrationRoundTrip(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_TEST_MIGRATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_TEST_MIGRATION_DATABASE_URL is not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	runner, err := Open(
		ctx,
		databaseURL,
		filepath.Join("..", "..", "..", "migrations"),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			30*time.Second,
		)
		defer cleanupCancel()
		restoreAdminHTTPBoundaryMigrationDatabase(
			t,
			cleanupCtx,
			runner,
		)
		_ = runner.Close()
	})

	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	assertInitialAdminTOTPMarkerEmpty(t, ctx, runner.database)
	if err := runner.Down(1); err != nil {
		t.Fatalf("migrate v14 to v13 before HTTP boundary fixtures: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 13)
	cleanupAdminHTTPBoundaryMigrationFixture(t, ctx, runner.database)

	if err := runner.Down(1); err != nil {
		t.Fatalf("migrate v13 to v12: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 12)
	if err := runner.Down(1); err != nil {
		t.Fatalf("migrate v12 to v11: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 11)
	injectAdminHTTPBoundaryRogueACL(t, ctx, runner.database)
	upFixture := adminHTTPBoundaryMigrationFixture{
		challengeID: "00000000-0000-7000-8000-000000001f03",
		sessionID:   "00000000-0000-7000-8000-000000001f04",
		familyID:    "00000000-0000-7000-8000-000000001f05",
		tokenID:     "00000000-0000-7000-8000-000000001f06",
		tokenByte:   "a1",
	}
	seedAdminHTTPBoundaryMigrationFixture(
		t,
		ctx,
		runner.database,
		upFixture,
	)

	if err := stepAdminHTTPBoundaryMigrationUp(runner); err != nil {
		t.Fatalf("migrate v11 to v12: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 12)
	assertAdminHTTPBoundaryInvalidated(
		t,
		ctx,
		runner.database,
		upFixture,
		"000012",
		"up",
	)
	assertAdminHTTPBoundaryV12ACL(t, ctx, runner.database)

	downFixture := adminHTTPBoundaryMigrationFixture{
		challengeID: "00000000-0000-7000-8000-000000001f13",
		sessionID:   "00000000-0000-7000-8000-000000001f14",
		familyID:    "00000000-0000-7000-8000-000000001f15",
		tokenID:     "00000000-0000-7000-8000-000000001f16",
		tokenByte:   "b1",
	}
	seedAdminHTTPBoundaryMigrationFixture(
		t,
		ctx,
		runner.database,
		downFixture,
	)
	if err := runner.Down(1); err != nil {
		t.Fatalf("migrate v12 to v11 after fixture: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 11)
	assertAdminHTTPBoundaryInvalidated(
		t,
		ctx,
		runner.database,
		downFixture,
		"000012",
		"down",
	)
	assertAdminHTTPBoundaryV11ACL(t, ctx, runner.database)

	if err := stepAdminHTTPBoundaryMigrationUp(runner); err != nil {
		t.Fatalf("restore migration integration database to v12: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 12)
	assertAdminHTTPBoundaryV12ACL(t, ctx, runner.database)
	if err := stepAdminHTTPBoundaryMigrationUp(runner); err != nil {
		t.Fatalf("restore migration integration database to v13: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 13)
	cleanupAdminHTTPBoundaryMigrationFixture(t, ctx, runner.database)
	assertAdminHTTPBoundaryMigrationFixtureAbsent(t, ctx, runner.database)
	if err := stepAdminHTTPBoundaryMigrationUp(runner); err != nil {
		t.Fatalf("restore migration integration database to v14: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	assertInitialAdminTOTPMarkerEmpty(t, ctx, runner.database)
}

func TestAdminHashLogoutBoundaryMigrationRoundTrip(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_TEST_MIGRATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_TEST_MIGRATION_DATABASE_URL is not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	runner, err := Open(
		ctx,
		databaseURL,
		filepath.Join("..", "..", "..", "migrations"),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			30*time.Second,
		)
		defer cleanupCancel()
		restoreAdminHTTPBoundaryMigrationDatabase(
			t,
			cleanupCtx,
			runner,
		)
		_ = runner.Close()
	})

	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	assertInitialAdminTOTPMarkerEmpty(t, ctx, runner.database)
	if err := runner.Down(1); err != nil {
		t.Fatalf("migrate v14 to v13 before hash logout fixtures: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 13)
	cleanupAdminHTTPBoundaryMigrationFixture(t, ctx, runner.database)
	injectAdminHashLogoutRogueACL(t, ctx, runner.database, true)
	downFixture := adminHTTPBoundaryMigrationFixture{
		challengeID: "00000000-0000-7000-8000-000000001f23",
		sessionID:   "00000000-0000-7000-8000-000000001f24",
		familyID:    "00000000-0000-7000-8000-000000001f25",
		tokenID:     "00000000-0000-7000-8000-000000001f26",
		tokenByte:   "c1",
	}
	seedAdminHTTPBoundaryMigrationFixture(
		t,
		ctx,
		runner.database,
		downFixture,
	)
	if err := runner.Down(1); err != nil {
		t.Fatalf("migrate v13 to v12 after fixture: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 12)
	assertAdminHTTPBoundaryInvalidated(
		t,
		ctx,
		runner.database,
		downFixture,
		"000013",
		"down",
	)
	assertAdminHashLogoutV12ACL(t, ctx, runner.database)
	cleanupAdminHashLogoutRogueRoles(t, ctx, runner.database)

	injectAdminHashLogoutRogueACL(t, ctx, runner.database, false)
	upFixture := adminHTTPBoundaryMigrationFixture{
		challengeID: "00000000-0000-7000-8000-000000001f33",
		sessionID:   "00000000-0000-7000-8000-000000001f34",
		familyID:    "00000000-0000-7000-8000-000000001f35",
		tokenID:     "00000000-0000-7000-8000-000000001f36",
		tokenByte:   "d1",
	}
	seedAdminHTTPBoundaryMigrationFixture(
		t,
		ctx,
		runner.database,
		upFixture,
	)
	if err := stepAdminHTTPBoundaryMigrationUp(runner); err != nil {
		t.Fatalf("migrate v12 to v13 after fixture: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 13)
	assertAdminHTTPBoundaryInvalidated(
		t,
		ctx,
		runner.database,
		upFixture,
		"000013",
		"up",
	)
	assertAdminHashLogoutV13ACL(t, ctx, runner.database)
	cleanupAdminHashLogoutRogueRoles(t, ctx, runner.database)
	cleanupAdminHTTPBoundaryMigrationFixture(t, ctx, runner.database)
	assertAdminHTTPBoundaryMigrationFixtureAbsent(t, ctx, runner.database)
	if err := stepAdminHTTPBoundaryMigrationUp(runner); err != nil {
		t.Fatalf("restore migration integration database to v14: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	assertInitialAdminTOTPMarkerEmpty(t, ctx, runner.database)
}

const (
	adminHTTPBoundaryMigrationUserID   = "00000000-0000-7000-8000-000000001f01"
	adminHTTPBoundaryMigrationMethodID = "00000000-0000-7000-8000-000000001f02"
	adminHTTPBoundaryRogueRole         = "w2cpay_test_auth_rogue"
	adminHTTPBoundaryChildRole         = "w2cpay_test_auth_rogue_child"
	adminHashLogoutRogueRole           = "w2cpay_test_logout_rogue"
	adminHashLogoutChildRole           = "w2cpay_test_logout_rogue_child"
)

type adminHTTPBoundaryMigrationFixture struct {
	challengeID string
	sessionID   string
	familyID    string
	tokenID     string
	tokenByte   string
}

func seedAdminHTTPBoundaryMigrationFixture(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture adminHTTPBoundaryMigrationFixture,
) {
	t.Helper()
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = transaction.Rollback() }()
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.users (
			id, username, email, password_hash, status, two_factor_enabled
		)
		VALUES (
			$1::uuid,
			'boundary-migration-admin',
			'boundary-migration-admin@example.invalid',
			'$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
			'ACTIVE',
			true
		)
		ON CONFLICT (id) DO NOTHING
	`, adminHTTPBoundaryMigrationUserID); err != nil {
		t.Fatalf("seed migration user: %v", err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.user_mfa_methods (
			id, user_id, method_type, secret_ciphertext, secret_nonce,
			secret_key_version, status, verified_at
		)
		VALUES (
			$1::uuid,
			$2::uuid,
			'TOTP',
			decode(repeat('c1', 48), 'hex'),
			decode(repeat('c2', 12), 'hex'),
			1,
			'ACTIVE',
			statement_timestamp()
		)
		ON CONFLICT (id) DO NOTHING
	`, adminHTTPBoundaryMigrationMethodID,
		adminHTTPBoundaryMigrationUserID); err != nil {
		t.Fatalf("seed migration MFA method: %v", err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.mfa_challenges (
			id, user_id, mfa_method_id, purpose, action_code,
			credential_version, created_ip, status, expires_at,
			preauth_token_hash, client_binding_hash
		)
		VALUES (
			$1::uuid,
			$2::uuid,
			$3::uuid,
			'LOGIN',
			'ADMIN_LOGIN',
			1,
			'192.0.2.31',
			'PENDING',
			statement_timestamp() + interval '5 minutes',
			decode(repeat($4, 32), 'hex'),
			decode(repeat($5, 32), 'hex')
		)
	`, fixture.challengeID,
		adminHTTPBoundaryMigrationUserID,
		adminHTTPBoundaryMigrationMethodID,
		fixture.tokenByte,
		fixture.tokenByte[:1]+"2"); err != nil {
		t.Fatalf("seed migration challenge: %v", err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.auth_sessions (
			id, user_id, family_id, status, created_ip, last_seen_ip,
			user_agent_hash, mfa_satisfied_at, expires_at
		)
		VALUES (
			$1::uuid,
			$2::uuid,
			$3::uuid,
			'ACTIVE',
			'192.0.2.31',
			'192.0.2.31',
			decode(repeat('d1', 32), 'hex'),
			statement_timestamp(),
			statement_timestamp() + interval '2 hours'
		)
	`, fixture.sessionID,
		adminHTTPBoundaryMigrationUserID,
		fixture.familyID); err != nil {
		t.Fatalf("seed migration session: %v", err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.auth_refresh_tokens (
			id, session_id, family_id, token_hash, status, expires_at
		)
		VALUES (
			$1::uuid,
			$2::uuid,
			$3::uuid,
			decode(repeat($4, 32), 'hex'),
			'ACTIVE',
			statement_timestamp() + interval '90 minutes'
		)
	`, fixture.tokenID,
		fixture.sessionID,
		fixture.familyID,
		fixture.tokenByte); err != nil {
		t.Fatalf("seed migration refresh token: %v", err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatalf("commit migration fixture: %v", err)
	}
}

func injectAdminHTTPBoundaryRogueACL(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin rogue ACL injection: %v", err)
	}
	defer func() { _ = transaction.Rollback() }()
	statements := []string{
		`CREATE ROLE w2cpay_test_auth_rogue
		 NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
		 NOREPLICATION NOBYPASSRLS`,
		`CREATE ROLE w2cpay_test_auth_rogue_child
		 NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
		 NOREPLICATION NOBYPASSRLS`,
		`GRANT USAGE ON SCHEMA auth TO w2cpay_test_auth_rogue`,
		`GRANT EXECUTE ON FUNCTION auth.create_admin_login_mfa_preauth(
			uuid, bigint, inet, bytea, bytea, integer, integer
		 ) TO w2cpay_test_auth_rogue WITH GRANT OPTION`,
		`GRANT EXECUTE ON FUNCTION auth.rotate_auth_refresh_token(
			uuid, uuid, bytea, uuid, bytea, timestamptz, inet, bytea
		 ) TO w2cpay_test_auth_rogue WITH GRANT OPTION`,
		`SET LOCAL ROLE w2cpay_test_auth_rogue`,
		`GRANT EXECUTE ON FUNCTION auth.create_admin_login_mfa_preauth(
			uuid, bigint, inet, bytea, bytea, integer, integer
		 ) TO w2cpay_test_auth_rogue_child`,
		`GRANT EXECUTE ON FUNCTION auth.rotate_auth_refresh_token(
			uuid, uuid, bytea, uuid, bytea, timestamptz, inet, bytea
		 ) TO w2cpay_test_auth_rogue_child`,
	}
	for _, statement := range statements {
		if _, err := transaction.ExecContext(ctx, statement); err != nil {
			t.Fatalf("inject rogue function ACL: %v", err)
		}
	}
	if err := transaction.Commit(); err != nil {
		t.Fatalf("commit rogue ACL injection: %v", err)
	}
}

func injectAdminHashLogoutRogueACL(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	hashOnlyFunctionExists bool,
) {
	t.Helper()
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin logout rogue ACL injection: %v", err)
	}
	defer func() { _ = transaction.Rollback() }()
	statements := []string{
		`CREATE ROLE w2cpay_test_logout_rogue
		 NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
		 NOREPLICATION NOBYPASSRLS`,
		`CREATE ROLE w2cpay_test_logout_rogue_child
		 NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
		 NOREPLICATION NOBYPASSRLS`,
		`GRANT USAGE ON SCHEMA auth TO w2cpay_test_logout_rogue`,
		`GRANT EXECUTE ON FUNCTION auth.revoke_auth_session(
			uuid, uuid, uuid, text, inet, bytea
		 ) TO w2cpay_test_logout_rogue WITH GRANT OPTION`,
	}
	if hashOnlyFunctionExists {
		statements = append(statements,
			`GRANT EXECUTE ON FUNCTION auth.revoke_admin_session_by_refresh_hash(
				bytea, inet, bytea
			 ) TO w2cpay_test_logout_rogue WITH GRANT OPTION`,
		)
	}
	statements = append(statements,
		`SET LOCAL ROLE w2cpay_test_logout_rogue`,
		`GRANT EXECUTE ON FUNCTION auth.revoke_auth_session(
			uuid, uuid, uuid, text, inet, bytea
		 ) TO w2cpay_test_logout_rogue_child`,
	)
	if hashOnlyFunctionExists {
		statements = append(statements,
			`GRANT EXECUTE ON FUNCTION auth.revoke_admin_session_by_refresh_hash(
				bytea, inet, bytea
			 ) TO w2cpay_test_logout_rogue_child`,
		)
	}
	for _, statement := range statements {
		if _, err := transaction.ExecContext(ctx, statement); err != nil {
			t.Fatalf("inject logout rogue function ACL: %v", err)
		}
	}
	if err := transaction.Commit(); err != nil {
		t.Fatalf("commit logout rogue ACL injection: %v", err)
	}
}

func cleanupAdminHashLogoutRogueRoles(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	_, _ = database.ExecContext(
		ctx,
		`DROP OWNED BY w2cpay_test_logout_rogue_child CASCADE`,
	)
	_, _ = database.ExecContext(
		ctx,
		`DROP OWNED BY w2cpay_test_logout_rogue CASCADE`,
	)
	_, _ = database.ExecContext(
		ctx,
		`DROP ROLE IF EXISTS w2cpay_test_logout_rogue_child`,
	)
	_, _ = database.ExecContext(
		ctx,
		`DROP ROLE IF EXISTS w2cpay_test_logout_rogue`,
	)
}

func assertAdminHTTPBoundaryInvalidated(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture adminHTTPBoundaryMigrationFixture,
	migration string,
	direction string,
) {
	t.Helper()
	var challengeStatus, sessionStatus, tokenStatus string
	if err := database.QueryRowContext(ctx, `
		SELECT c.status, s.status, t.status
		FROM auth.mfa_challenges AS c
		CROSS JOIN auth.auth_sessions AS s
		CROSS JOIN auth.auth_refresh_tokens AS t
		WHERE c.id = $1::uuid
		  AND s.id = $2::uuid
		  AND t.id = $3::uuid
	`, fixture.challengeID, fixture.sessionID, fixture.tokenID).Scan(
		&challengeStatus,
		&sessionStatus,
		&tokenStatus,
	); err != nil {
		t.Fatalf("read %s invalidation state: %v", direction, err)
	}
	if challengeStatus != "FAILED" ||
		sessionStatus != "REVOKED" ||
		tokenStatus != "REVOKED" {
		t.Fatalf(
			"%s invalidation = challenge:%s session:%s token:%s",
			direction,
			challengeStatus,
			sessionStatus,
			tokenStatus,
		)
	}
	var eventCount int
	if err := database.QueryRowContext(ctx, `
		SELECT COUNT(*)::integer
		FROM auth.auth_security_events
		WHERE session_id = $1::uuid
		  AND event_type = 'auth.session.revoked'
		  AND details->>'reason' = 'AUTH_BOUNDARY_MIGRATION'
		  AND details->>'migration' = $2
		  AND details->>'direction' = $3
	`, fixture.sessionID, migration, direction).Scan(&eventCount); err != nil {
		t.Fatalf("read %s invalidation event: %v", direction, err)
	}
	if eventCount != 1 {
		t.Fatalf("%s invalidation events = %d; want 1", direction, eventCount)
	}
}

func assertAdminHTTPBoundaryV12ACL(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	assertAdminHTTPBoundaryFunctionACL(
		t,
		ctx,
		database,
		"auth.create_admin_login_mfa_preauth(uuid,bigint,inet,bytea,bytea,integer,integer)",
		true,
	)
	assertAdminHTTPBoundaryFunctionACL(
		t,
		ctx,
		database,
		"auth.rotate_admin_refresh_token(bytea,uuid,bytea,timestamptz,inet,bytea)",
		true,
	)
	assertAdminHTTPBoundaryFunctionACL(
		t,
		ctx,
		database,
		"auth.rotate_auth_refresh_token(uuid,uuid,bytea,uuid,bytea,timestamptz,inet,bytea)",
		false,
	)
}

func assertAdminHTTPBoundaryV11ACL(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	assertAdminHTTPBoundaryFunctionACL(
		t,
		ctx,
		database,
		"auth.create_admin_login_mfa_preauth(uuid,bigint,inet,bytea,bytea,integer,integer)",
		true,
	)
	assertAdminHTTPBoundaryFunctionACL(
		t,
		ctx,
		database,
		"auth.rotate_auth_refresh_token(uuid,uuid,bytea,uuid,bytea,timestamptz,inet,bytea)",
		true,
	)
	var hashOnlyFunctionExists bool
	if err := database.QueryRowContext(ctx, `
		SELECT to_regprocedure(
			'auth.rotate_admin_refresh_token(bytea,uuid,bytea,timestamptz,inet,bytea)'
		) IS NOT NULL
	`).Scan(&hashOnlyFunctionExists); err != nil {
		t.Fatal(err)
	}
	if hashOnlyFunctionExists {
		t.Fatal("v11 unexpectedly retained the v12 hash-only function")
	}
}

func assertAdminHashLogoutV13ACL(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	assertAdminHTTPBoundaryFunctionACL(
		t,
		ctx,
		database,
		"auth.revoke_admin_session_by_refresh_hash(bytea,inet,bytea)",
		true,
	)
	assertAdminHTTPBoundaryFunctionACL(
		t,
		ctx,
		database,
		"auth.revoke_auth_session(uuid,uuid,uuid,text,inet,bytea)",
		false,
	)
}

func assertAdminHashLogoutV12ACL(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	assertAdminHTTPBoundaryFunctionACL(
		t,
		ctx,
		database,
		"auth.revoke_auth_session(uuid,uuid,uuid,text,inet,bytea)",
		true,
	)
	var hashOnlyFunctionExists bool
	if err := database.QueryRowContext(ctx, `
		SELECT to_regprocedure(
			'auth.revoke_admin_session_by_refresh_hash(bytea,inet,bytea)'
		) IS NOT NULL
	`).Scan(&hashOnlyFunctionExists); err != nil {
		t.Fatal(err)
	}
	if hashOnlyFunctionExists {
		t.Fatal("v12 unexpectedly retained the v13 hash-only logout function")
	}
}

func assertAdminHTTPBoundaryFunctionACL(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	functionIdentity string,
	authAllowed bool,
) {
	t.Helper()
	var unexpected int
	if err := database.QueryRowContext(ctx, `
		WITH target AS (
			SELECT p.oid, p.proowner, p.proacl
			FROM pg_catalog.pg_proc AS p
			WHERE p.oid = to_regprocedure($1)
		),
		grants AS (
			SELECT
				acl.grantee,
				acl.privilege_type,
				acl.is_grantable
			FROM target
			CROSS JOIN LATERAL pg_catalog.aclexplode(
				COALESCE(
					target.proacl,
					pg_catalog.acldefault('f', target.proowner)
				)
			) AS acl
			WHERE acl.grantee <> target.proowner
		)
		SELECT COUNT(*)::integer
		FROM grants
		WHERE privilege_type <> 'EXECUTE'
		   OR is_grantable
		   OR (
				$2::boolean
				AND grantee <> (
					SELECT oid
					FROM pg_catalog.pg_roles
					WHERE rolname = 'w2cpay_auth'
				)
		   )
		   OR (NOT $2::boolean)
	`, functionIdentity, authAllowed).Scan(&unexpected); err != nil {
		t.Fatalf("inspect ACL for %s: %v", functionIdentity, err)
	}
	var nonOwnerGrantCount int
	if err := database.QueryRowContext(ctx, `
		WITH target AS (
			SELECT p.proowner, p.proacl
			FROM pg_catalog.pg_proc AS p
			WHERE p.oid = to_regprocedure($1)
		)
		SELECT COUNT(*)::integer
		FROM target
		CROSS JOIN LATERAL pg_catalog.aclexplode(
			COALESCE(
				target.proacl,
				pg_catalog.acldefault('f', target.proowner)
			)
		) AS acl
		WHERE acl.grantee <> target.proowner
	`, functionIdentity).Scan(&nonOwnerGrantCount); err != nil {
		t.Fatalf("count ACL for %s: %v", functionIdentity, err)
	}
	wantCount := 0
	if authAllowed {
		wantCount = 1
	}
	if unexpected != 0 || nonOwnerGrantCount != wantCount {
		t.Fatalf(
			"ACL for %s unexpected=%d grants=%d want=%d",
			functionIdentity,
			unexpected,
			nonOwnerGrantCount,
			wantCount,
		)
	}
}

func assertAdminHTTPBoundaryMigrationVersion(
	t *testing.T,
	runner *Runner,
	want uint,
) {
	t.Helper()
	version, dirty, err := runner.Version()
	if err != nil {
		t.Fatal(err)
	}
	if version != want || dirty {
		t.Fatalf("version=%d dirty=%t; want version=%d clean", version, dirty, want)
	}
}

func stepAdminHTTPBoundaryMigrationUp(runner *Runner) error {
	return runner.instance.Steps(1)
}

func cleanupAdminHTTPBoundaryMigrationFixture(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	statements := []string{
		`DELETE FROM auth.auth_security_events
		 WHERE user_id = $1::uuid`,
		`DELETE FROM auth.auth_refresh_tokens
		 WHERE session_id IN (
			SELECT id FROM auth.auth_sessions WHERE user_id = $1::uuid
		 )`,
		`DELETE FROM auth.auth_sessions
		 WHERE user_id = $1::uuid`,
		`DELETE FROM auth.mfa_challenges
		 WHERE user_id = $1::uuid`,
		`DELETE FROM auth.user_mfa_methods
		 WHERE user_id = $1::uuid`,
		`DELETE FROM auth.users
		 WHERE id = $1::uuid`,
	}
	for _, statement := range statements {
		_, _ = database.ExecContext(
			ctx,
			statement,
			adminHTTPBoundaryMigrationUserID,
		)
	}
	_, _ = database.ExecContext(
		ctx,
		`DROP OWNED BY w2cpay_test_auth_rogue_child CASCADE`,
	)
	_, _ = database.ExecContext(
		ctx,
		`DROP OWNED BY w2cpay_test_auth_rogue CASCADE`,
	)
	_, _ = database.ExecContext(
		ctx,
		`DROP ROLE IF EXISTS w2cpay_test_auth_rogue_child`,
	)
	_, _ = database.ExecContext(
		ctx,
		`DROP ROLE IF EXISTS w2cpay_test_auth_rogue`,
	)
	cleanupAdminHashLogoutRogueRoles(t, ctx, database)
}
