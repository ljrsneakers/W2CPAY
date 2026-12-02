package migration

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type initialAdminTOTPBackfillFixture struct {
	name                   string
	applicationName        string
	userID                 string
	methodID               string
	challengeID            string
	sessionID              string
	familyID               string
	activeTokenOneID       string
	activeTokenTwoID       string
	usedTokenID            string
	username               string
	email                  string
	twoFactorEnabled       bool
	credentialVersion      int64
	methodStatus           string
	methodVerified         bool
	evidenceSource         string
	secretCiphertextByte   string
	secretNonceByte        string
	challengeTokenByte     string
	challengeBindingByte   string
	userAgentByte          string
	activeTokenOneHashByte string
	activeTokenTwoHashByte string
	usedTokenHashByte      string
}

func TestInitialAdminTOTPBackfillActiveVerified(t *testing.T) {
	runInitialAdminTOTPBackfillSuccess(
		t,
		initialAdminTOTPActiveBackfillFixture(),
	)
}

func TestInitialAdminTOTPBackfillHistoricalDisabled(t *testing.T) {
	runInitialAdminTOTPBackfillSuccess(
		t,
		initialAdminTOTPHistoricalBackfillFixture(),
	)
}

func TestInitialAdminTOTPBackfillRejectsInconsistentEnabledState(t *testing.T) {
	fixture := initialAdminTOTPInvalidBackfillFixture()
	databaseURL := os.Getenv("W2CPAY_TEST_MIGRATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_TEST_MIGRATION_DATABASE_URL is not configured")
	}
	databaseURL = initialAdminTOTPApplicationURL(
		t,
		databaseURL,
		fixture.applicationName,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	migrationDirectory := filepath.Join("..", "..", "..", "migrations")
	runner, err := Open(ctx, databaseURL, migrationDirectory)
	if err != nil {
		t.Fatal(err)
	}
	fixtureSeeded := false
	fixtureCleaned := false
	failureVerified := false
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			30*time.Second,
		)
		defer cleanupCancel()
		if runner == nil {
			t.Error("invalid-backfill migration runner is unavailable")
			return
		}
		if !fixtureCleaned {
			if cleanupErr := recoverInitialAdminTOTPBackfillTest(
				cleanupCtx,
				runner,
				fixture,
				fixtureSeeded,
				failureVerified,
			); cleanupErr != nil {
				t.Errorf("recover invalid backfill fixture: %v", cleanupErr)
			}
		}
		_ = runner.Close()
	})

	assertInitialAdminTOTPBackfillDatabaseEmpty(
		t,
		ctx,
		runner,
		fixture,
	)
	if err := runner.Down(1); err != nil {
		t.Fatalf("migrate v14 to v13 before invalid backfill: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 13)
	seedInitialAdminTOTPBackfillFixture(t, ctx, runner.database, fixture)
	fixtureSeeded = true
	assertInitialAdminTOTPBackfillFixtureBeforeMigration(
		t,
		ctx,
		runner.database,
		fixture,
	)

	err = runner.instance.Migrate(14)
	if err == nil {
		t.Fatal("v14 migration accepted enabled MFA without a verified active TOTP")
	}
	if !strings.Contains(
		err.Error(),
		"initial administrator has an inconsistent enabled MFA state",
	) {
		t.Fatalf("v14 migration failed for an unexpected reason: %v", err)
	}
	failureVerified = true

	// The explicit migration transaction is aborted after its deliberate
	// exception. Reopen before inspecting dirty metadata or unchanged data.
	if err := runner.Close(); err != nil {
		t.Fatalf("close rejected invalid-backfill runner: %v", err)
	}
	runner = nil
	runner, err = Open(ctx, databaseURL, migrationDirectory)
	if err != nil {
		t.Fatalf("reopen rejected invalid-backfill runner: %v", err)
	}

	version, dirty, err := runner.Version()
	if err != nil {
		t.Fatalf("read rejected invalid-backfill version: %v", err)
	}
	if version != 14 || !dirty {
		t.Fatalf(
			"rejected v14 migration metadata version=%d dirty=%t; want 14/true",
			version,
			dirty,
		)
	}
	assertInitialAdminTOTPInvalidBackfillAtomic(
		t,
		ctx,
		runner.database,
		fixture,
	)

	if err := runner.instance.Force(13); err != nil {
		t.Fatalf("restore verified failed migration metadata to v13: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 13)
	if err := cleanupInitialAdminTOTPBackfillFixture(
		ctx,
		runner.database,
		fixture,
		false,
	); err != nil {
		t.Fatal(err)
	}
	fixtureSeeded = false
	if err := runner.instance.Migrate(14); err != nil {
		t.Fatalf("restore clean invalid-backfill database to v14: %v", err)
	}
	fixtureCleaned = true
	assertInitialAdminTOTPBackfillDatabaseEmpty(
		t,
		ctx,
		runner,
		fixture,
	)
}

func runInitialAdminTOTPBackfillSuccess(
	t *testing.T,
	fixture initialAdminTOTPBackfillFixture,
) {
	t.Helper()
	databaseURL := os.Getenv("W2CPAY_TEST_MIGRATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_TEST_MIGRATION_DATABASE_URL is not configured")
	}
	databaseURL = initialAdminTOTPApplicationURL(
		t,
		databaseURL,
		fixture.applicationName,
	)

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
	fixtureSeeded := false
	fixtureCleaned := false
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			30*time.Second,
		)
		defer cleanupCancel()
		if !fixtureCleaned {
			if cleanupErr := recoverInitialAdminTOTPBackfillTest(
				cleanupCtx,
				runner,
				fixture,
				fixtureSeeded,
				false,
			); cleanupErr != nil {
				t.Errorf(
					"recover %s backfill fixture: %v",
					fixture.name,
					cleanupErr,
				)
			}
		}
		_ = runner.Close()
	})

	assertInitialAdminTOTPBackfillDatabaseEmpty(
		t,
		ctx,
		runner,
		fixture,
	)
	if err := runner.Down(1); err != nil {
		t.Fatalf("migrate v14 to v13 before %s backfill: %v", fixture.name, err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 13)
	seedInitialAdminTOTPBackfillFixture(t, ctx, runner.database, fixture)
	fixtureSeeded = true
	assertInitialAdminTOTPBackfillFixtureBeforeMigration(
		t,
		ctx,
		runner.database,
		fixture,
	)

	if err := runner.instance.Migrate(14); err != nil {
		t.Fatalf("migrate %s backfill v13 to v14: %v", fixture.name, err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	assertInitialAdminTOTPBackfillResult(
		t,
		ctx,
		runner.database,
		fixture,
	)

	if err := cleanupInitialAdminTOTPBackfillFixture(
		ctx,
		runner.database,
		fixture,
		true,
	); err != nil {
		t.Fatal(err)
	}
	fixtureSeeded = false
	fixtureCleaned = true
	assertInitialAdminTOTPBackfillDatabaseEmpty(
		t,
		ctx,
		runner,
		fixture,
	)
}

func seedInitialAdminTOTPBackfillFixture(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
) {
	t.Helper()
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = transaction.Rollback() }()

	var bootstrapCount, userCount int
	if err := transaction.QueryRowContext(ctx, `
		SELECT
			(SELECT count(*)::integer FROM auth.bootstrap_initialization),
			(SELECT count(*)::integer FROM auth.users WHERE id = $1::uuid)
	`, fixture.userID).Scan(&bootstrapCount, &userCount); err != nil {
		t.Fatalf("inspect pre-seed backfill state: %v", err)
	}
	if bootstrapCount != 0 || userCount != 0 {
		t.Fatalf(
			"refusing %s seed bootstrap=%d fixture_users=%d",
			fixture.name,
			bootstrapCount,
			userCount,
		)
	}

	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.users (
			id,
			username,
			email,
			password_hash,
			status,
			two_factor_enabled,
			credential_version
		)
		VALUES (
			$1::uuid,
			$2,
			$3,
			'$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
			'ACTIVE',
			$4,
			$5
		)
	`, fixture.userID,
		fixture.username,
		fixture.email,
		fixture.twoFactorEnabled,
		fixture.credentialVersion); err != nil {
		t.Fatalf("seed %s user: %v", fixture.name, err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.user_mfa_methods (
			id,
			user_id,
			method_type,
			secret_ciphertext,
			secret_nonce,
			secret_key_version,
			status,
			verified_at
		)
		VALUES (
			$1::uuid,
			$2::uuid,
			'TOTP',
			decode(repeat($3, 48), 'hex'),
			decode(repeat($4, 12), 'hex'),
			7,
			$5,
			CASE WHEN $6::boolean
			     THEN statement_timestamp()
			     ELSE NULL END
		)
	`, fixture.methodID,
		fixture.userID,
		fixture.secretCiphertextByte,
		fixture.secretNonceByte,
		fixture.methodStatus,
		fixture.methodVerified); err != nil {
		t.Fatalf("seed %s MFA method: %v", fixture.name, err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.auth_sessions (
			id,
			user_id,
			family_id,
			status,
			created_ip,
			last_seen_ip,
			user_agent_hash,
			mfa_satisfied_at,
			expires_at
		)
		VALUES (
			$1::uuid,
			$2::uuid,
			$3::uuid,
			'ACTIVE',
			'192.0.2.81',
			'192.0.2.81',
			decode(repeat($4, 32), 'hex'),
			statement_timestamp(),
			statement_timestamp() + interval '2 hours'
		)
	`, fixture.sessionID,
		fixture.userID,
		fixture.familyID,
		fixture.userAgentByte); err != nil {
		t.Fatalf("seed %s auth session: %v", fixture.name, err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.mfa_challenges (
			id,
			user_id,
			session_id,
			mfa_method_id,
			purpose,
			action_code,
			credential_version,
			created_ip,
			status,
			expires_at,
			preauth_token_hash,
			client_binding_hash
		)
		VALUES (
			$1::uuid,
			$2::uuid,
			$3::uuid,
			$4::uuid,
			'LOGIN',
			'ADMIN_LOGIN',
			$5,
			'192.0.2.81',
			'PENDING',
			statement_timestamp() + interval '5 minutes',
			decode(repeat($6, 32), 'hex'),
			decode(repeat($7, 32), 'hex')
		)
	`, fixture.challengeID,
		fixture.userID,
		fixture.sessionID,
		fixture.methodID,
		fixture.credentialVersion,
		fixture.challengeTokenByte,
		fixture.challengeBindingByte); err != nil {
		t.Fatalf("seed %s login challenge: %v", fixture.name, err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.auth_refresh_tokens (
			id,
			session_id,
			family_id,
			token_hash,
			status,
			expires_at,
			used_at
		)
		VALUES
			(
				$1::uuid,
				$4::uuid,
				$5::uuid,
				decode(repeat($6, 32), 'hex'),
				'ACTIVE',
				statement_timestamp() + interval '90 minutes',
				NULL
			),
			(
				$2::uuid,
				$4::uuid,
				$5::uuid,
				decode(repeat($7, 32), 'hex'),
				'ACTIVE',
				statement_timestamp() + interval '90 minutes',
				NULL
			),
			(
				$3::uuid,
				$4::uuid,
				$5::uuid,
				decode(repeat($8, 32), 'hex'),
				'USED',
				statement_timestamp() + interval '90 minutes',
				statement_timestamp()
			)
	`, fixture.activeTokenOneID,
		fixture.activeTokenTwoID,
		fixture.usedTokenID,
		fixture.sessionID,
		fixture.familyID,
		fixture.activeTokenOneHashByte,
		fixture.activeTokenTwoHashByte,
		fixture.usedTokenHashByte); err != nil {
		t.Fatalf("seed %s refresh tokens: %v", fixture.name, err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.bootstrap_initialization (
			singleton,
			initial_user_id,
			evidence_source
		)
		VALUES (true, $1::uuid, 'FUNCTION')
	`, fixture.userID); err != nil {
		t.Fatalf("seed %s bootstrap marker: %v", fixture.name, err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatalf("commit %s backfill fixture: %v", fixture.name, err)
	}
}

func assertInitialAdminTOTPBackfillFixtureBeforeMigration(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
) {
	t.Helper()
	var enabled bool
	var credentialVersion int64
	var challengeStatus, sessionStatus string
	if err := database.QueryRowContext(ctx, `
		SELECT
			u.two_factor_enabled,
			u.credential_version,
			challenge.status,
			session.status
		FROM auth.users AS u
		JOIN auth.mfa_challenges AS challenge
		  ON challenge.user_id = u.id
		 AND challenge.id = $2::uuid
		JOIN auth.auth_sessions AS session
		  ON session.user_id = u.id
		 AND session.id = $3::uuid
		WHERE u.id = $1::uuid
	`, fixture.userID, fixture.challengeID, fixture.sessionID).Scan(
		&enabled,
		&credentialVersion,
		&challengeStatus,
		&sessionStatus,
	); err != nil {
		t.Fatalf("inspect %s fixture before migration: %v", fixture.name, err)
	}
	if enabled != fixture.twoFactorEnabled ||
		credentialVersion != fixture.credentialVersion ||
		challengeStatus != "PENDING" ||
		sessionStatus != "ACTIVE" {
		t.Fatalf(
			"%s pre-migration state enabled=%t cv=%d challenge=%s session=%s",
			fixture.name,
			enabled,
			credentialVersion,
			challengeStatus,
			sessionStatus,
		)
	}
	assertInitialAdminTOTPBackfillTokenStates(
		t,
		ctx,
		database,
		fixture,
		false,
	)
}

func assertInitialAdminTOTPBackfillResult(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
) {
	t.Helper()
	var enabled bool
	var credentialVersion int64
	var challengeStatus, sessionStatus string
	var sessionRevokedAt sql.NullTime
	if err := database.QueryRowContext(ctx, `
		SELECT
			u.two_factor_enabled,
			u.credential_version,
			challenge.status,
			session.status,
			session.revoked_at
		FROM auth.users AS u
		JOIN auth.mfa_challenges AS challenge
		  ON challenge.user_id = u.id
		 AND challenge.id = $2::uuid
		JOIN auth.auth_sessions AS session
		  ON session.user_id = u.id
		 AND session.id = $3::uuid
		WHERE u.id = $1::uuid
	`, fixture.userID, fixture.challengeID, fixture.sessionID).Scan(
		&enabled,
		&credentialVersion,
		&challengeStatus,
		&sessionStatus,
		&sessionRevokedAt,
	); err != nil {
		t.Fatalf("inspect %s backfill result: %v", fixture.name, err)
	}
	if enabled != fixture.twoFactorEnabled ||
		credentialVersion != fixture.credentialVersion+1 ||
		challengeStatus != "FAILED" ||
		sessionStatus != "REVOKED" ||
		!sessionRevokedAt.Valid {
		t.Fatalf(
			"%s result enabled=%t cv=%d challenge=%s session=%s revoked=%t",
			fixture.name,
			enabled,
			credentialVersion,
			challengeStatus,
			sessionStatus,
			sessionRevokedAt.Valid,
		)
	}
	assertInitialAdminTOTPBackfillTokenStates(
		t,
		ctx,
		database,
		fixture,
		true,
	)
	assertInitialAdminTOTPBackfillMarker(t, ctx, database, fixture)
	assertInitialAdminTOTPBackfillEvidence(t, ctx, database, fixture)
}

func assertInitialAdminTOTPBackfillTokenStates(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
	migrated bool,
) {
	t.Helper()
	rows, err := database.QueryContext(ctx, `
		SELECT id::text, status, revoked_at
		FROM auth.auth_refresh_tokens
		WHERE id IN ($1::uuid, $2::uuid, $3::uuid)
		ORDER BY id::text
	`, fixture.activeTokenOneID,
		fixture.activeTokenTwoID,
		fixture.usedTokenID)
	if err != nil {
		t.Fatalf("read %s refresh token states: %v", fixture.name, err)
	}
	defer rows.Close()

	seen := make(map[string]bool, 3)
	for rows.Next() {
		var id, status string
		var revokedAt sql.NullTime
		if err := rows.Scan(&id, &status, &revokedAt); err != nil {
			t.Fatalf("scan %s refresh token state: %v", fixture.name, err)
		}
		seen[id] = true
		if id == fixture.usedTokenID {
			if status != "USED" || revokedAt.Valid {
				t.Fatalf(
					"%s used token status=%s revoked=%t",
					fixture.name,
					status,
					revokedAt.Valid,
				)
			}
			continue
		}
		wantStatus := "ACTIVE"
		wantRevoked := false
		if migrated {
			wantStatus = "REVOKED"
			wantRevoked = true
		}
		if status != wantStatus || revokedAt.Valid != wantRevoked {
			t.Fatalf(
				"%s active token %s status=%s revoked=%t; want %s/%t",
				fixture.name,
				id,
				status,
				revokedAt.Valid,
				wantStatus,
				wantRevoked,
			)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate %s refresh token states: %v", fixture.name, err)
	}
	if len(seen) != 3 {
		t.Fatalf("%s refresh token count=%d; want 3", fixture.name, len(seen))
	}
}

func assertInitialAdminTOTPBackfillMarker(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
) {
	t.Helper()
	var initialUserID, methodID, evidenceSource, evidenceText string
	var activatedAt sql.NullTime
	var previousVersion, newVersion int64
	var challengeCount, sessionCount, tokenCount int
	var historyCount int
	var verified, manualReview bool
	if err := database.QueryRowContext(ctx, `
		SELECT
			initial_user_id::text,
			mfa_method_id::text,
			activated_at,
			evidence_source,
			evidence::text,
			(evidence->>'previous_credential_version')::bigint,
			(evidence->>'new_credential_version')::bigint,
			(evidence->>'failed_login_challenge_count')::integer,
			(evidence->>'revoked_session_count')::integer,
			(evidence->>'revoked_refresh_token_count')::integer,
			(evidence->>'historical_method_count')::integer,
			(evidence->>'verified')::boolean,
			(evidence->>'manual_review_required')::boolean
		FROM auth.initial_admin_mfa_enrollments
		WHERE singleton
	`).Scan(
		&initialUserID,
		&methodID,
		&activatedAt,
		&evidenceSource,
		&evidenceText,
		&previousVersion,
		&newVersion,
		&challengeCount,
		&sessionCount,
		&tokenCount,
		&historyCount,
		&verified,
		&manualReview,
	); err != nil {
		t.Fatalf("inspect %s backfill marker: %v", fixture.name, err)
	}
	wantActivated := fixture.evidenceSource == "MIGRATION_ACTIVE_TOTP"
	wantVerified := wantActivated
	wantManualReview := !wantActivated
	if initialUserID != fixture.userID ||
		methodID != fixture.methodID ||
		evidenceSource != fixture.evidenceSource ||
		activatedAt.Valid != wantActivated ||
		previousVersion != fixture.credentialVersion ||
		newVersion != fixture.credentialVersion+1 ||
		challengeCount != 1 ||
		sessionCount != 1 ||
		tokenCount != 2 ||
		historyCount != 1 ||
		verified != wantVerified ||
		manualReview != wantManualReview {
		t.Fatalf(
			"%s marker mismatch user=%s method=%s source=%s activated=%t cv=%d/%d counts=%d/%d/%d history=%d verified=%t review=%t",
			fixture.name,
			initialUserID,
			methodID,
			evidenceSource,
			activatedAt.Valid,
			previousVersion,
			newVersion,
			challengeCount,
			sessionCount,
			tokenCount,
			historyCount,
			verified,
			manualReview,
		)
	}
	assertInitialAdminTOTPBackfillPayloadSafe(
		t,
		ctx,
		database,
		fixture,
		evidenceText,
	)
}

func assertInitialAdminTOTPBackfillEvidence(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
) {
	t.Helper()
	var liveClientAddress sql.NullString
	var liveApplicationName string
	if err := database.QueryRowContext(ctx, `
		SELECT
			inet_client_addr()::text,
			current_setting('application_name')
	`).Scan(&liveClientAddress, &liveApplicationName); err != nil {
		t.Fatalf("read %s live client metadata: %v", fixture.name, err)
	}
	if liveApplicationName != fixture.applicationName {
		t.Fatalf(
			"%s live application_name=%q; want %q",
			fixture.name,
			liveApplicationName,
			fixture.applicationName,
		)
	}

	rows, err := database.QueryContext(ctx, `
		SELECT
			event_type,
			session_id::text,
			ip_address::text,
			details::text,
			details->>'client_application'
		FROM auth.auth_security_events
		WHERE user_id = $1::uuid
		ORDER BY event_type, session_id::text NULLS FIRST
	`, fixture.userID)
	if err != nil {
		t.Fatalf("read %s migration security events: %v", fixture.name, err)
	}
	defer rows.Close()
	eventCount := 0
	boundaryEventCount := 0
	sessionEventCount := 0
	var securityPayload strings.Builder
	for rows.Next() {
		var eventType, details, applicationName string
		var sessionID, clientAddress sql.NullString
		if err := rows.Scan(
			&eventType,
			&sessionID,
			&clientAddress,
			&details,
			&applicationName,
		); err != nil {
			t.Fatalf("scan %s migration security event: %v", fixture.name, err)
		}
		eventCount++
		if !initialAdminTOTPNullStringEqual(clientAddress, liveClientAddress) {
			t.Fatalf(
				"%s security client_addr=%v; live=%v",
				fixture.name,
				clientAddress,
				liveClientAddress,
			)
		}
		if applicationName != fixture.applicationName {
			t.Fatalf(
				"%s security application_name=%q; want %q",
				fixture.name,
				applicationName,
				fixture.applicationName,
			)
		}
		switch eventType {
		case "auth.initial_admin.mfa_boundary_imported":
			boundaryEventCount++
			if sessionID.Valid {
				t.Fatalf("%s boundary event unexpectedly has session", fixture.name)
			}
		case "auth.session.revoked":
			sessionEventCount++
			if !sessionID.Valid || sessionID.String != fixture.sessionID {
				t.Fatalf(
					"%s revoked event session=%v; want %s",
					fixture.name,
					sessionID,
					fixture.sessionID,
				)
			}
		default:
			t.Fatalf(
				"%s unexpected migration security event %q",
				fixture.name,
				eventType,
			)
		}
		securityPayload.WriteString(details)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate %s migration security events: %v", fixture.name, err)
	}
	if eventCount != 2 ||
		boundaryEventCount != 1 ||
		sessionEventCount != 1 {
		t.Fatalf(
			"%s migration security events total=%d boundary=%d session=%d",
			fixture.name,
			eventCount,
			boundaryEventCount,
			sessionEventCount,
		)
	}

	var auditClientAddress sql.NullString
	var auditUserAgent, oldData, newData, reason string
	if err := database.QueryRowContext(ctx, `
		SELECT
			ip_address::text,
			user_agent,
			old_data::text,
			new_data::text,
			reason
		FROM audit.audit_logs
		WHERE user_id = $1::uuid
		  AND action = 'auth.initial_admin.mfa_boundary_imported'
	`, fixture.userID).Scan(
		&auditClientAddress,
		&auditUserAgent,
		&oldData,
		&newData,
		&reason,
	); err != nil {
		t.Fatalf("inspect %s migration audit: %v", fixture.name, err)
	}
	if !initialAdminTOTPNullStringEqual(
		auditClientAddress,
		liveClientAddress,
	) ||
		auditUserAgent != fixture.applicationName ||
		reason != "Imported pre-v14 initial administrator MFA boundary" {
		t.Fatalf(
			"%s audit client=%v agent=%q reason=%q",
			fixture.name,
			auditClientAddress,
			auditUserAgent,
			reason,
		)
	}
	assertInitialAdminTOTPBackfillPayloadSafe(
		t,
		ctx,
		database,
		fixture,
		securityPayload.String()+oldData+newData,
	)

	var auditCount, timestepCount int
	if err := database.QueryRowContext(ctx, `
		SELECT
			(
				SELECT count(*)::integer
				FROM audit.audit_logs
				WHERE user_id = $1::uuid
				  AND action =
				      'auth.initial_admin.mfa_boundary_imported'
			),
			(
				SELECT count(*)::integer
				FROM auth.mfa_used_timesteps
				WHERE user_id = $1::uuid
			)
	`, fixture.userID).Scan(&auditCount, &timestepCount); err != nil {
		t.Fatalf("count %s migration evidence: %v", fixture.name, err)
	}
	if auditCount != 1 || timestepCount != 0 {
		t.Fatalf(
			"%s audit_count=%d timestep_count=%d; want 1/0",
			fixture.name,
			auditCount,
			timestepCount,
		)
	}
}

func assertInitialAdminTOTPBackfillPayloadSafe(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
	payload string,
) {
	t.Helper()
	var ciphertextHex, nonceHex string
	if err := database.QueryRowContext(ctx, `
		SELECT
			encode(secret_ciphertext, 'hex'),
			encode(secret_nonce, 'hex')
		FROM auth.user_mfa_methods
		WHERE id = $1::uuid
		  AND user_id = $2::uuid
	`, fixture.methodID, fixture.userID).Scan(
		&ciphertextHex,
		&nonceHex,
	); err != nil {
		t.Fatalf("read %s secret fingerprints: %v", fixture.name, err)
	}
	lowerPayload := strings.ToLower(payload)
	for _, forbidden := range []string{
		"secret",
		"ciphertext",
		"nonce",
		"timestep",
		strings.ToLower(ciphertextHex),
		strings.ToLower(nonceHex),
	} {
		if strings.Contains(lowerPayload, forbidden) {
			t.Fatalf(
				"%s migration evidence leaked forbidden value %q",
				fixture.name,
				forbidden,
			)
		}
	}
}

func assertInitialAdminTOTPInvalidBackfillAtomic(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
) {
	t.Helper()
	assertInitialAdminTOTPBoundaryAbsent(t, ctx, database)
	assertInitialAdminTOTPBackfillFixtureBeforeMigration(
		t,
		ctx,
		database,
		fixture,
	)
	var verifiedAt sql.NullTime
	var sessionRevokedAt sql.NullTime
	var methodStatus, ciphertextHex, nonceHex string
	var keyVersion int
	var securityCount, auditCount int
	if err := database.QueryRowContext(ctx, `
		SELECT
			method.status,
			method.verified_at,
			encode(method.secret_ciphertext, 'hex'),
			encode(method.secret_nonce, 'hex'),
			method.secret_key_version,
			(
				SELECT session.revoked_at
				FROM auth.auth_sessions AS session
				WHERE session.id = $3::uuid
				  AND session.user_id = $1::uuid
			),
			(
				SELECT count(*)::integer
				FROM auth.auth_security_events
				WHERE user_id = $1::uuid
			),
			(
				SELECT count(*)::integer
				FROM audit.audit_logs
				WHERE user_id = $1::uuid
				  AND action =
				      'auth.initial_admin.mfa_boundary_imported'
			)
		FROM auth.user_mfa_methods AS method
		WHERE method.id = $2::uuid
		  AND method.user_id = $1::uuid
	`, fixture.userID, fixture.methodID, fixture.sessionID).Scan(
		&methodStatus,
		&verifiedAt,
		&ciphertextHex,
		&nonceHex,
		&keyVersion,
		&sessionRevokedAt,
		&securityCount,
		&auditCount,
	); err != nil {
		t.Fatalf("inspect rejected %s atomic state: %v", fixture.name, err)
	}
	if methodStatus != fixture.methodStatus ||
		verifiedAt.Valid ||
		ciphertextHex != strings.Repeat(fixture.secretCiphertextByte, 48) ||
		nonceHex != strings.Repeat(fixture.secretNonceByte, 12) ||
		keyVersion != 7 ||
		sessionRevokedAt.Valid ||
		securityCount != 0 ||
		auditCount != 0 {
		t.Fatalf(
			"rejected %s partial state method=%s verified=%t key=%d session_revoked=%t security=%d audit=%d",
			fixture.name,
			methodStatus,
			verifiedAt.Valid,
			keyVersion,
			sessionRevokedAt.Valid,
			securityCount,
			auditCount,
		)
	}
	if err := initialAdminTOTPBootstrapFixtureExactError(
		ctx,
		database,
		fixture,
	); err != nil {
		t.Fatal(err)
	}
}

func cleanupInitialAdminTOTPBackfillFixture(
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
	v14MarkerExpected bool,
) error {
	if err := initialAdminTOTPBootstrapFixtureExactError(
		ctx,
		database,
		fixture,
	); err != nil {
		return err
	}
	if err := initialAdminTOTPBackfillFixtureIdentityError(
		ctx,
		database,
		fixture,
	); err != nil {
		return err
	}
	if v14MarkerExpected {
		if err := initialAdminTOTPBackfillMarkerExactError(
			ctx,
			database,
			fixture,
		); err != nil {
			return err
		}
	} else {
		var markerRelation bool
		if err := database.QueryRowContext(ctx, `
			SELECT to_regclass(
				'auth.initial_admin_mfa_enrollments'
			) IS NOT NULL
		`).Scan(&markerRelation); err != nil {
			return fmt.Errorf("inspect failed-backfill marker relation: %w", err)
		}
		if markerRelation {
			return fmt.Errorf(
				"refusing v13 cleanup while v14 marker table exists",
			)
		}
	}

	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s strict cleanup: %w", fixture.name, err)
	}
	defer func() { _ = transaction.Rollback() }()
	if _, err := transaction.ExecContext(
		ctx,
		`SET LOCAL ROLE w2cpay_table_owner`,
	); err != nil {
		return fmt.Errorf("assume table owner for %s cleanup: %w", fixture.name, err)
	}
	if v14MarkerExpected {
		if _, err := transaction.ExecContext(ctx, `
			ALTER TABLE auth.initial_admin_mfa_enrollments
			    DISABLE TRIGGER trg_initial_admin_mfa_enrollment_immutable
		`); err != nil {
			return fmt.Errorf("disable %s enrollment marker trigger: %w", fixture.name, err)
		}
		result, err := transaction.ExecContext(ctx, `
			DELETE FROM auth.initial_admin_mfa_enrollments
			WHERE singleton
			  AND initial_user_id = $1::uuid
			  AND mfa_method_id = $2::uuid
			  AND evidence_source = $3
			  AND evidence = $4::jsonb
		`, fixture.userID,
			fixture.methodID,
			fixture.evidenceSource,
			initialAdminTOTPExpectedBackfillEvidence(fixture))
		if err != nil {
			return fmt.Errorf("delete exact %s enrollment marker: %w", fixture.name, err)
		}
		if err := initialAdminTOTPRequireRows(result, 1, "enrollment marker"); err != nil {
			return err
		}
		if _, err := transaction.ExecContext(ctx, `
			ALTER TABLE auth.initial_admin_mfa_enrollments
			    ENABLE ALWAYS TRIGGER trg_initial_admin_mfa_enrollment_immutable
		`); err != nil {
			return fmt.Errorf("restore %s enrollment marker trigger: %w", fixture.name, err)
		}
	}
	if _, err := transaction.ExecContext(ctx, `
		ALTER TABLE auth.bootstrap_initialization
		    DISABLE TRIGGER trg_bootstrap_initialization_immutable
	`); err != nil {
		return fmt.Errorf("disable %s bootstrap marker trigger: %w", fixture.name, err)
	}
	result, err := transaction.ExecContext(ctx, `
		DELETE FROM auth.bootstrap_initialization
		WHERE singleton
		  AND initial_user_id = $1::uuid
		  AND evidence_source = 'FUNCTION'
	`, fixture.userID)
	if err != nil {
		return fmt.Errorf("delete exact %s bootstrap marker: %w", fixture.name, err)
	}
	if err := initialAdminTOTPRequireRows(result, 1, "bootstrap marker"); err != nil {
		return err
	}
	if _, err := transaction.ExecContext(ctx, `
		ALTER TABLE auth.bootstrap_initialization
		    ENABLE TRIGGER trg_bootstrap_initialization_immutable
	`); err != nil {
		return fmt.Errorf("restore %s bootstrap marker trigger: %w", fixture.name, err)
	}

	deletions := []struct {
		label string
		query string
		args  []any
		rows  int64
	}{
		{
			label: "security events",
			query: `
				DELETE FROM auth.auth_security_events
				WHERE user_id = $1::uuid
				  AND event_type IN (
				      'auth.session.revoked',
				      'auth.initial_admin.mfa_boundary_imported'
				  )
			`,
			args: []any{fixture.userID},
			rows: func() int64 {
				if v14MarkerExpected {
					return 2
				}
				return 0
			}(),
		},
		{
			label: "audit event",
			query: `
				DELETE FROM audit.audit_logs
				WHERE user_id = $1::uuid
				  AND action =
				      'auth.initial_admin.mfa_boundary_imported'
			`,
			args: []any{fixture.userID},
			rows: func() int64 {
				if v14MarkerExpected {
					return 1
				}
				return 0
			}(),
		},
		{
			label: "refresh tokens",
			query: `
				DELETE FROM auth.auth_refresh_tokens
				WHERE session_id = $1::uuid
				  AND id IN ($2::uuid, $3::uuid, $4::uuid)
			`,
			args: []any{
				fixture.sessionID,
				fixture.activeTokenOneID,
				fixture.activeTokenTwoID,
				fixture.usedTokenID,
			},
			rows: 3,
		},
		{
			label: "login challenge",
			query: `
				DELETE FROM auth.mfa_challenges
				WHERE id = $1::uuid
				  AND user_id = $2::uuid
				  AND session_id = $3::uuid
				  AND mfa_method_id = $4::uuid
			`,
			args: []any{
				fixture.challengeID,
				fixture.userID,
				fixture.sessionID,
				fixture.methodID,
			},
			rows: 1,
		},
		{
			label: "auth session",
			query: `
				DELETE FROM auth.auth_sessions
				WHERE id = $1::uuid
				  AND user_id = $2::uuid
				  AND family_id = $3::uuid
			`,
			args: []any{
				fixture.sessionID,
				fixture.userID,
				fixture.familyID,
			},
			rows: 1,
		},
		{
			label: "MFA method",
			query: `
				DELETE FROM auth.user_mfa_methods
				WHERE id = $1::uuid
				  AND user_id = $2::uuid
			`,
			args: []any{fixture.methodID, fixture.userID},
			rows: 1,
		},
		{
			label: "user",
			query: `
				DELETE FROM auth.users
				WHERE id = $1::uuid
				  AND username = $2
				  AND email = $3
			`,
			args: []any{fixture.userID, fixture.username, fixture.email},
			rows: 1,
		},
	}
	for _, deletion := range deletions {
		result, err := transaction.ExecContext(
			ctx,
			deletion.query,
			deletion.args...,
		)
		if err != nil {
			return fmt.Errorf("delete %s %s: %w", fixture.name, deletion.label, err)
		}
		if err := initialAdminTOTPRequireRows(
			result,
			deletion.rows,
			deletion.label,
		); err != nil {
			return err
		}
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit %s strict cleanup: %w", fixture.name, err)
	}

	if v14MarkerExpected {
		if err := initialAdminTOTPMarkerTriggerAlwaysError(ctx, database); err != nil {
			return err
		}
	}
	var bootstrapTriggerMode string
	if err := database.QueryRowContext(ctx, `
		SELECT tgenabled::text
		FROM pg_catalog.pg_trigger
		WHERE tgrelid = 'auth.bootstrap_initialization'::regclass
		  AND tgname = 'trg_bootstrap_initialization_immutable'
		  AND NOT tgisinternal
	`).Scan(&bootstrapTriggerMode); err != nil {
		return fmt.Errorf("inspect restored bootstrap trigger: %w", err)
	}
	if bootstrapTriggerMode != "O" {
		return fmt.Errorf(
			"bootstrap marker trigger mode=%q; want enabled",
			bootstrapTriggerMode,
		)
	}
	return nil
}

func recoverInitialAdminTOTPBackfillTest(
	ctx context.Context,
	runner *Runner,
	fixture initialAdminTOTPBackfillFixture,
	fixtureSeeded bool,
	failureVerified bool,
) error {
	version, dirty, err := runner.Version()
	if err != nil {
		return fmt.Errorf("read %s recovery version: %w", fixture.name, err)
	}
	if dirty {
		if !failureVerified {
			return fmt.Errorf(
				"refusing to force unverified dirty %s database version=%d",
				fixture.name,
				version,
			)
		}
		if err := runner.instance.Force(13); err != nil {
			return fmt.Errorf("force verified %s failure to v13: %w", fixture.name, err)
		}
		version, dirty, err = runner.Version()
		if err != nil {
			return fmt.Errorf(
				"read forced %s recovery version: %w",
				fixture.name,
				err,
			)
		}
		if version != 13 || dirty {
			return fmt.Errorf(
				"forced %s recovery version=%d dirty=%t; want 13/false",
				fixture.name,
				version,
				dirty,
			)
		}
	}
	if !fixtureSeeded {
		if version == 13 {
			if err := runner.instance.Migrate(14); err != nil {
				return fmt.Errorf("restore unseeded %s database to v14: %w", fixture.name, err)
			}
			version = 14
		}
		if version != 14 {
			return fmt.Errorf(
				"unseeded %s recovery version=%d; want v14",
				fixture.name,
				version,
			)
		}
		return nil
	}

	switch version {
	case 13:
		if err := cleanupInitialAdminTOTPBackfillFixture(
			ctx,
			runner.database,
			fixture,
			false,
		); err != nil {
			return err
		}
		if err := runner.instance.Migrate(14); err != nil {
			return fmt.Errorf("restore cleaned %s database to v14: %w", fixture.name, err)
		}
	case 14:
		if err := cleanupInitialAdminTOTPBackfillFixture(
			ctx,
			runner.database,
			fixture,
			true,
		); err != nil {
			return err
		}
	default:
		return fmt.Errorf(
			"refusing %s fixture cleanup at version=%d",
			fixture.name,
			version,
		)
	}
	return nil
}

func assertInitialAdminTOTPBackfillDatabaseEmpty(
	t *testing.T,
	ctx context.Context,
	runner *Runner,
	fixture initialAdminTOTPBackfillFixture,
) {
	t.Helper()
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	assertInitialAdminTOTPMarkerEmpty(t, ctx, runner.database)
	var bootstrapCount, fixtureUserCount int
	if err := runner.database.QueryRowContext(ctx, `
		SELECT
			(SELECT count(*)::integer FROM auth.bootstrap_initialization),
			(SELECT count(*)::integer FROM auth.users WHERE id = $1::uuid)
	`, fixture.userID).Scan(&bootstrapCount, &fixtureUserCount); err != nil {
		t.Fatalf("inspect %s empty backfill database: %v", fixture.name, err)
	}
	if bootstrapCount != 0 || fixtureUserCount != 0 {
		t.Fatalf(
			"refusing %s test bootstrap=%d fixture_users=%d",
			fixture.name,
			bootstrapCount,
			fixtureUserCount,
		)
	}
}

func initialAdminTOTPBackfillFixtureIdentityError(
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
) error {
	var exactUsers, userMethods, userChallenges, userSessions int
	var sessionTokens int
	if err := database.QueryRowContext(ctx, `
		SELECT
			(
				SELECT count(*)::integer
				FROM auth.users
				WHERE id = $1::uuid
				  AND username = $2
				  AND email = $3
			),
			(
				SELECT count(*)::integer
				FROM auth.user_mfa_methods
				WHERE user_id = $1::uuid
				  AND id = $4::uuid
			),
			(
				SELECT count(*)::integer
				FROM auth.mfa_challenges
				WHERE user_id = $1::uuid
				  AND id = $5::uuid
			),
			(
				SELECT count(*)::integer
				FROM auth.auth_sessions
				WHERE user_id = $1::uuid
				  AND id = $6::uuid
			),
			(
				SELECT count(*)::integer
				FROM auth.auth_refresh_tokens
				WHERE session_id = $6::uuid
				  AND id IN ($7::uuid, $8::uuid, $9::uuid)
			)
	`, fixture.userID,
		fixture.username,
		fixture.email,
		fixture.methodID,
		fixture.challengeID,
		fixture.sessionID,
		fixture.activeTokenOneID,
		fixture.activeTokenTwoID,
		fixture.usedTokenID).Scan(
		&exactUsers,
		&userMethods,
		&userChallenges,
		&userSessions,
		&sessionTokens,
	); err != nil {
		return fmt.Errorf("inspect %s fixture identity: %w", fixture.name, err)
	}
	if exactUsers != 1 ||
		userMethods != 1 ||
		userChallenges != 1 ||
		userSessions != 1 ||
		sessionTokens != 3 {
		return fmt.Errorf(
			"refusing %s cleanup identity user=%d method=%d challenge=%d session=%d tokens=%d",
			fixture.name,
			exactUsers,
			userMethods,
			userChallenges,
			userSessions,
			sessionTokens,
		)
	}
	return nil
}

func initialAdminTOTPBootstrapFixtureExactError(
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
) error {
	var total, exact int
	if err := database.QueryRowContext(ctx, `
		SELECT
			count(*)::integer,
			count(*) FILTER (
				WHERE singleton
				  AND initial_user_id = $1::uuid
				  AND evidence_source = 'FUNCTION'
			)::integer
		FROM auth.bootstrap_initialization
	`, fixture.userID).Scan(&total, &exact); err != nil {
		return fmt.Errorf("inspect %s bootstrap fixture: %w", fixture.name, err)
	}
	if total != 1 || exact != 1 {
		return fmt.Errorf(
			"refusing %s bootstrap cleanup total=%d exact=%d",
			fixture.name,
			total,
			exact,
		)
	}
	return nil
}

func initialAdminTOTPBackfillMarkerExactError(
	ctx context.Context,
	database *sql.DB,
	fixture initialAdminTOTPBackfillFixture,
) error {
	var total, exact int
	if err := database.QueryRowContext(ctx, `
		SELECT
			count(*)::integer,
			count(*) FILTER (
				WHERE singleton
				  AND initial_user_id = $1::uuid
				  AND mfa_method_id = $2::uuid
				  AND evidence_source = $3
				  AND evidence = $4::jsonb
				  AND (
				      ($3 = 'MIGRATION_ACTIVE_TOTP'
				       AND activated_at IS NOT NULL)
				      OR
				      ($3 = 'MIGRATION_HISTORY_MFA_DISABLED'
				       AND activated_at IS NULL)
				  )
			)::integer
		FROM auth.initial_admin_mfa_enrollments
	`, fixture.userID,
		fixture.methodID,
		fixture.evidenceSource,
		initialAdminTOTPExpectedBackfillEvidence(fixture)).Scan(
		&total,
		&exact,
	); err != nil {
		return fmt.Errorf("inspect %s enrollment marker fixture: %w", fixture.name, err)
	}
	if total != 1 || exact != 1 {
		return fmt.Errorf(
			"refusing %s enrollment marker cleanup total=%d exact=%d",
			fixture.name,
			total,
			exact,
		)
	}
	return nil
}

func initialAdminTOTPExpectedBackfillEvidence(
	fixture initialAdminTOTPBackfillFixture,
) string {
	active := fixture.evidenceSource == "MIGRATION_ACTIVE_TOTP"
	methodStatus := "HISTORICAL"
	if active {
		methodStatus = "ACTIVE"
	}
	return fmt.Sprintf(
		`{"migration":"000014","historical_method_count":1,"method_status":%q,"verified":%t,"manual_review_required":%t,"previous_credential_version":%d,"new_credential_version":%d,"failed_login_challenge_count":1,"revoked_session_count":1,"revoked_refresh_token_count":2}`,
		methodStatus,
		active,
		!active,
		fixture.credentialVersion,
		fixture.credentialVersion+1,
	)
}

func initialAdminTOTPRequireRows(
	result sql.Result,
	want int64,
	label string,
) error {
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count deleted %s: %w", label, err)
	}
	if rows != want {
		return fmt.Errorf("deleted %s rows=%d; want %d", label, rows, want)
	}
	return nil
}

func initialAdminTOTPApplicationURL(
	t *testing.T,
	databaseURL string,
	applicationName string,
) string {
	t.Helper()
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatalf("parse migration database URL: %v", err)
	}
	query := parsed.Query()
	query.Set("application_name", applicationName)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func initialAdminTOTPNullStringEqual(left, right sql.NullString) bool {
	return left.Valid == right.Valid && (!left.Valid || left.String == right.String)
}

func initialAdminTOTPActiveBackfillFixture() initialAdminTOTPBackfillFixture {
	return initialAdminTOTPBackfillFixture{
		name:                   "active-verified",
		applicationName:        "w2cpay-backfill-active",
		userID:                 "00000000-0000-7000-8000-000000002a01",
		methodID:               "00000000-0000-7000-8000-000000002a02",
		challengeID:            "00000000-0000-7000-8000-000000002a03",
		sessionID:              "00000000-0000-7000-8000-000000002a04",
		familyID:               "00000000-0000-7000-8000-000000002a05",
		activeTokenOneID:       "00000000-0000-7000-8000-000000002a06",
		activeTokenTwoID:       "00000000-0000-7000-8000-000000002a07",
		usedTokenID:            "00000000-0000-7000-8000-000000002a08",
		username:               "initial-admin-backfill-active",
		email:                  "initial-admin-backfill-active@example.invalid",
		twoFactorEnabled:       true,
		credentialVersion:      7,
		methodStatus:           "ACTIVE",
		methodVerified:         true,
		evidenceSource:         "MIGRATION_ACTIVE_TOTP",
		secretCiphertextByte:   "aa",
		secretNonceByte:        "ab",
		challengeTokenByte:     "ac",
		challengeBindingByte:   "ad",
		userAgentByte:          "ae",
		activeTokenOneHashByte: "a1",
		activeTokenTwoHashByte: "a2",
		usedTokenHashByte:      "a3",
	}
}

func initialAdminTOTPHistoricalBackfillFixture() initialAdminTOTPBackfillFixture {
	return initialAdminTOTPBackfillFixture{
		name:                   "historical-disabled",
		applicationName:        "w2cpay-backfill-history",
		userID:                 "00000000-0000-7000-8000-000000002b01",
		methodID:               "00000000-0000-7000-8000-000000002b02",
		challengeID:            "00000000-0000-7000-8000-000000002b03",
		sessionID:              "00000000-0000-7000-8000-000000002b04",
		familyID:               "00000000-0000-7000-8000-000000002b05",
		activeTokenOneID:       "00000000-0000-7000-8000-000000002b06",
		activeTokenTwoID:       "00000000-0000-7000-8000-000000002b07",
		usedTokenID:            "00000000-0000-7000-8000-000000002b08",
		username:               "initial-admin-backfill-history",
		email:                  "initial-admin-backfill-history@example.invalid",
		twoFactorEnabled:       false,
		credentialVersion:      11,
		methodStatus:           "REVOKED",
		methodVerified:         true,
		evidenceSource:         "MIGRATION_HISTORY_MFA_DISABLED",
		secretCiphertextByte:   "ba",
		secretNonceByte:        "bb",
		challengeTokenByte:     "bc",
		challengeBindingByte:   "bd",
		userAgentByte:          "be",
		activeTokenOneHashByte: "b1",
		activeTokenTwoHashByte: "b2",
		usedTokenHashByte:      "b3",
	}
}

func initialAdminTOTPInvalidBackfillFixture() initialAdminTOTPBackfillFixture {
	return initialAdminTOTPBackfillFixture{
		name:                   "invalid-enabled",
		applicationName:        "w2cpay-backfill-invalid",
		userID:                 "00000000-0000-7000-8000-000000002c01",
		methodID:               "00000000-0000-7000-8000-000000002c02",
		challengeID:            "00000000-0000-7000-8000-000000002c03",
		sessionID:              "00000000-0000-7000-8000-000000002c04",
		familyID:               "00000000-0000-7000-8000-000000002c05",
		activeTokenOneID:       "00000000-0000-7000-8000-000000002c06",
		activeTokenTwoID:       "00000000-0000-7000-8000-000000002c07",
		usedTokenID:            "00000000-0000-7000-8000-000000002c08",
		username:               "initial-admin-backfill-invalid",
		email:                  "initial-admin-backfill-invalid@example.invalid",
		twoFactorEnabled:       true,
		credentialVersion:      13,
		methodStatus:           "ACTIVE",
		methodVerified:         false,
		evidenceSource:         "",
		secretCiphertextByte:   "ca",
		secretNonceByte:        "cb",
		challengeTokenByte:     "cc",
		challengeBindingByte:   "cd",
		userAgentByte:          "ce",
		activeTokenOneHashByte: "c1",
		activeTokenTwoHashByte: "c2",
		usedTokenHashByte:      "c3",
	}
}
