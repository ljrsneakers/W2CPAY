package migration

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAdminSessionCredentialVersionMigrationRoundTrip(t *testing.T) {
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
		restoreAdminSessionCredentialMigrationDatabase(
			t,
			cleanupCtx,
			runner,
		)
		_ = runner.Close()
	})

	// The boundary suite deliberately starts and ends at v14. That lets the
	// older migration round-trip tests share one isolated database without
	// silently exercising the latest schema instead of their target boundary.
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	cleanupAdminSessionCredentialFixtures(t, ctx, runner.database)

	upFixture := adminSessionCredentialMigrationFixture{
		userID:    "00000000-0000-7000-8000-000000001d01",
		methodID:  "00000000-0000-7000-8000-000000001d02",
		sessionID: "00000000-0000-7000-8000-000000001d03",
		familyID:  "00000000-0000-7000-8000-000000001d04",
		tokenID:   "00000000-0000-7000-8000-000000001d05",
		username:  "credential-migration-up-admin",
		email:     "credential-migration-up-admin@example.invalid",
		tokenByte: "d1",
	}
	seedAdminSessionCredentialMigrationFixture(
		t,
		ctx,
		runner.database,
		upFixture,
	)
	if err := stepAdminHTTPBoundaryMigrationUp(runner); err != nil {
		t.Fatalf("migrate v14 to v15: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 15)
	assertAdminSessionCredentialDirectReadACL(
		t,
		ctx,
		runner.database,
		false,
	)
	assertAdminSessionCredentialUpInvalidated(
		t,
		ctx,
		runner.database,
		upFixture,
	)
	cleanupAdminSessionCredentialFixture(t, ctx, runner.database, upFixture)

	downFixture := adminSessionCredentialMigrationFixture{
		userID:    "00000000-0000-7000-8000-000000001d11",
		methodID:  "00000000-0000-7000-8000-000000001d12",
		sessionID: "00000000-0000-7000-8000-000000001d13",
		familyID:  "00000000-0000-7000-8000-000000001d14",
		tokenID:   "00000000-0000-7000-8000-000000001d15",
		username:  "credential-migration-down-admin",
		email:     "credential-migration-down-admin@example.invalid",
		tokenByte: "d2",
	}
	seedAdminSessionCredentialMigrationFixture(
		t,
		ctx,
		runner.database,
		downFixture,
	)
	assertAdminSessionCredentialValidationCount(
		t,
		ctx,
		runner.database,
		downFixture,
		1,
	)
	if _, err := runner.database.ExecContext(ctx, `
		UPDATE auth.users
		SET
		    credential_version = credential_version + 1,
		    updated_at = statement_timestamp()
		WHERE id = $1::uuid
	`, downFixture.userID); err != nil {
		t.Fatalf("advance credential version before downgrade: %v", err)
	}
	assertAdminSessionCredentialValidationCount(
		t,
		ctx,
		runner.database,
		downFixture,
		0,
	)
	assertAdminSessionCredentialCarrierStatus(
		t,
		ctx,
		runner.database,
		downFixture,
		"ACTIVE",
		"ACTIVE",
	)

	if err := runner.Down(1); err != nil {
		t.Fatalf("migrate v15 to v14: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	assertAdminSessionCredentialBoundaryAbsent(t, ctx, runner.database)
	assertAdminSessionCredentialDirectReadACL(
		t,
		ctx,
		runner.database,
		true,
	)
	assertAdminSessionCredentialCarrierStatus(
		t,
		ctx,
		runner.database,
		downFixture,
		"REVOKED",
		"REVOKED",
	)
	assertAdminSessionCredentialDownEvent(
		t,
		ctx,
		runner.database,
		downFixture,
	)
}

func assertAdminSessionCredentialDirectReadACL(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	want bool,
) {
	t.Helper()
	var sessionTable, sessionColumn bool
	var refreshTable, refreshColumn bool
	var eventTable, eventColumn bool
	if err := database.QueryRowContext(ctx, `
		SELECT
		    has_table_privilege(
		        'w2cpay_api', 'auth.auth_sessions', 'SELECT'
		    ),
		    has_any_column_privilege(
		        'w2cpay_api', 'auth.auth_sessions', 'SELECT'
		    ),
		    has_table_privilege(
		        'w2cpay_api', 'auth.auth_refresh_tokens', 'SELECT'
		    ),
		    has_any_column_privilege(
		        'w2cpay_api', 'auth.auth_refresh_tokens', 'SELECT'
		    ),
		    has_table_privilege(
		        'w2cpay_api', 'auth.auth_security_events', 'SELECT'
		    ),
		    has_any_column_privilege(
		        'w2cpay_api', 'auth.auth_security_events', 'SELECT'
		    )
	`).Scan(
		&sessionTable,
		&sessionColumn,
		&refreshTable,
		&refreshColumn,
		&eventTable,
		&eventColumn,
	); err != nil {
		t.Fatalf("inspect API Session-table ACL: %v", err)
	}
	if sessionTable != want ||
		sessionColumn != want ||
		refreshTable != want ||
		refreshColumn != want ||
		eventTable != want ||
		eventColumn != want {
		t.Fatalf(
			"API Session-table ACL session=%t/%t refresh=%t/%t event=%t/%t; want all %t",
			sessionTable,
			sessionColumn,
			refreshTable,
			refreshColumn,
			eventTable,
			eventColumn,
			want,
		)
	}
}

type adminSessionCredentialMigrationFixture struct {
	userID    string
	methodID  string
	sessionID string
	familyID  string
	tokenID   string
	username  string
	email     string
	tokenByte string
}

func seedAdminSessionCredentialMigrationFixture(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture adminSessionCredentialMigrationFixture,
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
		    $2,
		    $3,
		    '$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
		    'ACTIVE',
		    true
		)
	`, fixture.userID, fixture.username, fixture.email); err != nil {
		t.Fatalf("seed credential-migration user: %v", err)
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
		    decode(repeat('d3', 48), 'hex'),
		    decode(repeat('d4', 12), 'hex'),
		    1,
		    'ACTIVE',
		    statement_timestamp()
		)
	`, fixture.methodID, fixture.userID); err != nil {
		t.Fatalf("seed credential-migration MFA method: %v", err)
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
		    '192.0.2.41',
		    '192.0.2.41',
		    decode(repeat('d5', 32), 'hex'),
		    statement_timestamp(),
		    statement_timestamp() + interval '2 hours'
		)
	`, fixture.sessionID, fixture.userID, fixture.familyID); err != nil {
		t.Fatalf("seed credential-migration Session: %v", err)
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
		t.Fatalf("seed credential-migration refresh token: %v", err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatalf("commit credential-migration fixture: %v", err)
	}
}

func assertAdminSessionCredentialUpInvalidated(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture adminSessionCredentialMigrationFixture,
) {
	t.Helper()
	var sessionVersion int64
	var sessionStatus, tokenStatus string
	if err := database.QueryRowContext(ctx, `
		SELECT session.credential_version, session.status, token.status
		FROM auth.auth_sessions AS session
		JOIN auth.auth_refresh_tokens AS token
		  ON token.session_id = session.id
		WHERE session.id = $1::uuid
		  AND token.id = $2::uuid
	`, fixture.sessionID, fixture.tokenID).Scan(
		&sessionVersion,
		&sessionStatus,
		&tokenStatus,
	); err != nil {
		t.Fatalf("read v15 up invalidation: %v", err)
	}
	if sessionVersion != 1 ||
		sessionStatus != "REVOKED" ||
		tokenStatus != "REVOKED" {
		t.Fatalf(
			"v15 up state version=%d session=%s token=%s",
			sessionVersion,
			sessionStatus,
			tokenStatus,
		)
	}

	var eventCount int
	if err := database.QueryRowContext(ctx, `
		SELECT count(*)::integer
		FROM auth.auth_security_events
		WHERE user_id = $1::uuid
		  AND session_id = $2::uuid
		  AND event_type =
		      'auth.session.credential_version_migration_revoked'
		  AND details->>'migration' = '000015'
		  AND (details->>'credential_version')::bigint = 1
	`, fixture.userID, fixture.sessionID).Scan(&eventCount); err != nil {
		t.Fatalf("read v15 up invalidation event: %v", err)
	}
	if eventCount != 1 {
		t.Fatalf("v15 up invalidation events=%d; want 1", eventCount)
	}
}

func assertAdminSessionCredentialValidationCount(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture adminSessionCredentialMigrationFixture,
	want int,
) {
	t.Helper()
	var count int
	if err := database.QueryRowContext(ctx, `
		SELECT count(*)::integer
		FROM auth.validate_admin_access_session($1::uuid, $2::uuid)
	`, fixture.userID, fixture.sessionID).Scan(&count); err != nil {
		t.Fatalf("validate credential-bound Session: %v", err)
	}
	if count != want {
		t.Fatalf("credential-bound Session validation count=%d; want %d", count, want)
	}
}

func assertAdminSessionCredentialCarrierStatus(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture adminSessionCredentialMigrationFixture,
	wantSession string,
	wantToken string,
) {
	t.Helper()
	var sessionStatus, tokenStatus string
	if err := database.QueryRowContext(ctx, `
		SELECT session.status, token.status
		FROM auth.auth_sessions AS session
		JOIN auth.auth_refresh_tokens AS token
		  ON token.session_id = session.id
		WHERE session.id = $1::uuid
		  AND token.id = $2::uuid
	`, fixture.sessionID, fixture.tokenID).Scan(
		&sessionStatus,
		&tokenStatus,
	); err != nil {
		t.Fatalf("read credential carrier status: %v", err)
	}
	if sessionStatus != wantSession || tokenStatus != wantToken {
		t.Fatalf(
			"credential carrier session=%s token=%s; want %s/%s",
			sessionStatus,
			tokenStatus,
			wantSession,
			wantToken,
		)
	}
}

func assertAdminSessionCredentialBoundaryAbsent(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	var columnExists, functionExists, immutableFunctionExists bool
	var sessionTrigger, immutableTrigger, tokenTrigger bool
	if err := database.QueryRowContext(ctx, `
		SELECT
		    EXISTS (
		        SELECT 1
		        FROM pg_catalog.pg_attribute
		        WHERE attrelid = 'auth.auth_sessions'::regclass
		          AND attname = 'credential_version'
		          AND NOT attisdropped
		    ),
		    to_regprocedure(
		        'auth.validate_admin_access_session(uuid,uuid)'
		    ) IS NOT NULL,
		    to_regprocedure(
		        'auth.guard_admin_session_credential_version_immutable()'
		    ) IS NOT NULL,
		    EXISTS (
		        SELECT 1
		        FROM pg_catalog.pg_trigger
		        WHERE tgrelid = 'auth.auth_sessions'::regclass
		          AND tgname =
		              'trg_auth_sessions_stamp_credential_version'
		          AND NOT tgisinternal
		    ),
		    EXISTS (
		        SELECT 1
		        FROM pg_catalog.pg_trigger
		        WHERE tgrelid = 'auth.auth_sessions'::regclass
		          AND tgname =
		              'trg_auth_sessions_guard_credential_version_immutable'
		          AND NOT tgisinternal
		    ),
		    EXISTS (
		        SELECT 1
		        FROM pg_catalog.pg_trigger
		        WHERE tgrelid = 'auth.auth_refresh_tokens'::regclass
		          AND tgname =
		              'trg_auth_refresh_tokens_guard_credential_version'
		          AND NOT tgisinternal
		    )
	`).Scan(
		&columnExists,
		&functionExists,
		&immutableFunctionExists,
		&sessionTrigger,
		&immutableTrigger,
		&tokenTrigger,
	); err != nil {
		t.Fatalf("inspect v14 credential boundary: %v", err)
	}
	if columnExists ||
		functionExists ||
		immutableFunctionExists ||
		sessionTrigger ||
		immutableTrigger ||
		tokenTrigger {
		t.Fatalf(
			"v14 retained credential boundary column=%t function=%t immutable_function=%t session_trigger=%t immutable_trigger=%t token_trigger=%t",
			columnExists,
			functionExists,
			immutableFunctionExists,
			sessionTrigger,
			immutableTrigger,
			tokenTrigger,
		)
	}
}

func assertAdminSessionCredentialDownEvent(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture adminSessionCredentialMigrationFixture,
) {
	t.Helper()
	var eventCount int
	if err := database.QueryRowContext(ctx, `
		SELECT count(*)::integer
		FROM auth.auth_security_events
		WHERE user_id = $1::uuid
		  AND session_id = $2::uuid
		  AND event_type = 'auth.session.revoked'
		  AND details->>'reason' =
		      'AUTH_CREDENTIAL_VERSION_MIGRATION'
		  AND details->>'migration' = '000015'
		  AND details->>'direction' = 'down'
		  AND (details->>'credential_version')::bigint = 1
	`, fixture.userID, fixture.sessionID).Scan(&eventCount); err != nil {
		t.Fatalf("read v15 down invalidation event: %v", err)
	}
	if eventCount != 1 {
		t.Fatalf("v15 down invalidation events=%d; want 1", eventCount)
	}
}

func cleanupAdminSessionCredentialFixtures(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	for _, fixture := range []adminSessionCredentialMigrationFixture{
		{userID: "00000000-0000-7000-8000-000000001d01"},
		{userID: "00000000-0000-7000-8000-000000001d11"},
	} {
		cleanupAdminSessionCredentialFixture(t, ctx, database, fixture)
	}
}

func cleanupAdminSessionCredentialFixture(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture adminSessionCredentialMigrationFixture,
) {
	t.Helper()
	statements := []string{
		`DELETE FROM auth.auth_security_events
		 WHERE user_id = $1::uuid`,
		`DELETE FROM auth.auth_refresh_tokens
		 WHERE session_id IN (
		     SELECT id
		     FROM auth.auth_sessions
		     WHERE user_id = $1::uuid
		 )`,
		`DELETE FROM auth.auth_sessions
		 WHERE user_id = $1::uuid`,
		`DELETE FROM auth.user_mfa_methods
		 WHERE user_id = $1::uuid`,
		`DELETE FROM auth.users
		 WHERE id = $1::uuid`,
	}
	for _, statement := range statements {
		if _, err := database.ExecContext(ctx, statement, fixture.userID); err != nil {
			t.Errorf("clean credential-migration fixture: %v", err)
			return
		}
	}
}

func restoreAdminSessionCredentialMigrationDatabase(
	t *testing.T,
	ctx context.Context,
	runner *Runner,
) {
	t.Helper()
	version, dirty, err := runner.Version()
	if err != nil {
		t.Errorf("read credential-migration cleanup version: %v", err)
		return
	}
	if dirty {
		t.Errorf(
			"refusing to force dirty credential-migration database at v%d",
			version,
		)
		return
	}
	switch version {
	case 15:
		if err := runner.Down(1); err != nil {
			t.Errorf("restore credential-migration database to v14: %v", err)
			return
		}
	case 14:
	default:
		t.Errorf(
			"refusing credential-migration cleanup at unexpected v%d",
			version,
		)
		return
	}
	cleanupAdminSessionCredentialFixtures(t, ctx, runner.database)
	version, dirty, err = runner.Version()
	if err != nil || version != 14 || dirty {
		t.Errorf(
			"credential-migration cleanup ended version=%d dirty=%t err=%v",
			version,
			dirty,
			err,
		)
	}
}
