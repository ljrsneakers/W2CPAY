package migration

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	initialAdminTOTPMigrationUserID   = "00000000-0000-7000-8000-000000001e01"
	initialAdminTOTPMigrationMethodID = "00000000-0000-7000-8000-000000001e02"
	initialAdminTOTPMigrationEvidence = `{"test_fixture":"initial_admin_totp_migration"}`
)

func TestInitialAdminTOTPBoundaryMigrationRoundTrip(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_TEST_MIGRATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_TEST_MIGRATION_DATABASE_URL is not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	migrationDirectory := filepath.Join("..", "..", "..", "migrations")
	runner, err := Open(
		ctx,
		databaseURL,
		migrationDirectory,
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
		restoreEmptyInitialAdminTOTPMigrationDatabase(
			t,
			cleanupCtx,
			runner,
		)
		_ = runner.Close()
	})

	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	assertInitialAdminTOTPMarkerEmpty(t, ctx, runner.database)
	assertInitialAdminTOTPFunctionACLs(t, ctx, runner.database)
	assertInitialAdminTOTPDownLockOrder(t, migrationDirectory)

	if err := runner.Down(1); err != nil {
		t.Fatalf("migrate v14 to v13 with an empty marker: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 13)
	assertInitialAdminTOTPBoundaryAbsent(t, ctx, runner.database)
	assertInitialAdminTOTPActivationTransactionFailsAfterDown(
		t,
		ctx,
		runner.database,
	)

	if err := stepAdminHTTPBoundaryMigrationUp(runner); err != nil {
		t.Fatalf("migrate v13 to v14 with an empty marker: %v", err)
	}
	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	assertInitialAdminTOTPMarkerEmpty(t, ctx, runner.database)
	assertInitialAdminTOTPFunctionACLs(t, ctx, runner.database)
}

func TestInitialAdminTOTPBoundaryRefusesUsedMarkerDowngrade(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_TEST_MIGRATION_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("W2CPAY_TEST_MIGRATION_DATABASE_URL is not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	migrationDirectory := filepath.Join("..", "..", "..", "migrations")
	runner, err := Open(
		ctx,
		databaseURL,
		migrationDirectory,
	)
	if err != nil {
		t.Fatal(err)
	}
	refusalObserved := false
	fixtureCleaned := false
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			30*time.Second,
		)
		defer cleanupCancel()
		if runner == nil {
			t.Error("initial-admin TOTP migration runner is unavailable")
			return
		}
		if !fixtureCleaned {
			if cleanupErr := recoverUsedInitialAdminTOTPMigrationFixture(
				cleanupCtx,
				runner,
				refusalObserved,
			); cleanupErr != nil {
				t.Errorf(
					"recover used initial-admin TOTP migration fixture: %v",
					cleanupErr,
				)
			}
		}
		_ = runner.Close()
	})

	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	assertInitialAdminTOTPMarkerEmpty(t, ctx, runner.database)
	assertInitialAdminTOTPFunctionACLs(t, ctx, runner.database)
	seedUsedInitialAdminTOTPMigrationPrincipals(t, ctx, runner.database)
	markerTransaction := beginUsedInitialAdminTOTPMigrationMarker(
		t,
		ctx,
		runner.database,
	)
	markerCommitted := false
	t.Cleanup(func() {
		if !markerCommitted {
			_ = markerTransaction.Rollback()
		}
	})

	downResult := make(chan error, 1)
	go func() {
		downResult <- runner.Down(1)
	}()

	dirtyObserved := false
	dirtyDeadline := time.NewTimer(5 * time.Second)
	defer dirtyDeadline.Stop()
	dirtyPoll := time.NewTicker(10 * time.Millisecond)
	defer dirtyPoll.Stop()
	for !dirtyObserved {
		select {
		case earlyErr := <-downResult:
			t.Fatalf(
				"v14 downgrade completed before the marker transaction committed: %v",
				earlyErr,
			)
		case <-dirtyPoll.C:
			var dirty bool
			if queryErr := runner.database.QueryRowContext(ctx, `
				SELECT dirty
				FROM public.schema_migrations
				LIMIT 1
			`).Scan(&dirty); queryErr != nil {
				t.Fatalf("observe concurrent downgrade metadata: %v", queryErr)
			}
			dirtyObserved = dirty
		case <-dirtyDeadline.C:
			t.Fatal("timed out waiting for concurrent v14 downgrade")
		case <-ctx.Done():
			t.Fatalf("wait for concurrent v14 downgrade: %v", ctx.Err())
		}
	}
	select {
	case earlyErr := <-downResult:
		t.Fatalf(
			"v14 downgrade did not wait for the marker transaction: %v",
			earlyErr,
		)
	default:
	}

	if err := markerTransaction.Commit(); err != nil {
		t.Fatalf("commit permanent marker race fixture: %v", err)
	}
	markerCommitted = true

	select {
	case err = <-downResult:
	case <-ctx.Done():
		t.Fatalf("wait for refused concurrent v14 downgrade: %v", ctx.Err())
	}
	if err == nil {
		t.Fatal("v14 downgrade unexpectedly accepted a permanent MFA marker")
	}
	if !strings.Contains(
		err.Error(),
		"initial administrator MFA enrollment is permanently closed",
	) {
		t.Fatalf("v14 downgrade failed for an unexpected reason: %v", err)
	}
	refusalObserved = true

	// A migration SQL error leaves golang-migrate's PostgreSQL connection in
	// the failed explicit transaction. Close that connection and reopen the
	// runner before reading or repairing the dirty migration metadata.
	if err := runner.Close(); err != nil {
		t.Fatalf("close refused v14 migration runner: %v", err)
	}
	runner = nil
	runner, err = Open(ctx, databaseURL, migrationDirectory)
	if err != nil {
		t.Fatalf("reopen refused v14 migration runner: %v", err)
	}
	assertUsedInitialAdminTOTPMigrationFixture(t, ctx, runner.database)

	version, dirty, versionErr := runner.Version()
	if versionErr != nil {
		t.Fatalf("read version after refused v14 downgrade: %v", versionErr)
	}
	if !dirty {
		t.Fatalf(
			"refused v14 downgrade did not leave migrate dirty; version=%d",
			version,
		)
	}

	if err := recoverUsedInitialAdminTOTPMigrationFixture(
		ctx,
		runner,
		refusalObserved,
	); err != nil {
		t.Fatal(err)
	}
	fixtureCleaned = true

	assertAdminHTTPBoundaryMigrationVersion(t, runner, 14)
	assertInitialAdminTOTPMarkerEmpty(t, ctx, runner.database)
	assertInitialAdminTOTPMarkerTriggerAlways(t, ctx, runner.database)
	assertInitialAdminTOTPFunctionACLs(t, ctx, runner.database)
}

func restoreAdminHTTPBoundaryMigrationDatabase(
	t *testing.T,
	ctx context.Context,
	runner *Runner,
) {
	t.Helper()
	version, dirty, err := runner.Version()
	if err != nil {
		t.Errorf("read migration version during HTTP boundary cleanup: %v", err)
		return
	}
	if dirty {
		t.Errorf(
			"refusing to force dirty HTTP boundary test database; version=%d",
			version,
		)
		return
	}
	if version == 14 {
		if err := initialAdminTOTPMarkerEmptyError(ctx, runner.database); err != nil {
			t.Errorf("refusing to bypass v14 enrollment marker: %v", err)
			return
		}
		cleanupAdminHTTPBoundaryMigrationFixture(t, ctx, runner.database)
		if err := adminHTTPBoundaryMigrationFixtureAbsentError(
			ctx,
			runner.database,
		); err != nil {
			t.Errorf("clean HTTP boundary fixture at v14: %v", err)
		}
		return
	}
	if version < 11 || version > 13 {
		t.Errorf(
			"refusing unexpected HTTP boundary cleanup version=%d",
			version,
		)
		return
	}

	cleanupAdminHTTPBoundaryMigrationFixture(t, ctx, runner.database)
	if err := adminHTTPBoundaryMigrationFixtureAbsentError(
		ctx,
		runner.database,
	); err != nil {
		t.Errorf("clean HTTP boundary fixture before v14 restore: %v", err)
		return
	}
	if err := runner.instance.Migrate(14); err != nil {
		t.Errorf("restore HTTP boundary migration database to v14: %v", err)
		return
	}
	version, dirty, err = runner.Version()
	if err != nil || version != 14 || dirty {
		t.Errorf(
			"HTTP boundary cleanup ended version=%d dirty=%t err=%v",
			version,
			dirty,
			err,
		)
		return
	}
	if err := initialAdminTOTPMarkerEmptyError(ctx, runner.database); err != nil {
		t.Errorf("HTTP boundary cleanup produced a v14 marker: %v", err)
	}
}

func restoreEmptyInitialAdminTOTPMigrationDatabase(
	t *testing.T,
	ctx context.Context,
	runner *Runner,
) {
	t.Helper()
	version, dirty, err := runner.Version()
	if err != nil {
		t.Errorf("read initial-admin TOTP cleanup version: %v", err)
		return
	}
	if dirty {
		t.Errorf(
			"refusing to force dirty empty-marker test database; version=%d",
			version,
		)
		return
	}
	if version == 14 {
		if err := initialAdminTOTPMarkerEmptyError(ctx, runner.database); err != nil {
			t.Errorf("empty-marker test left permanent evidence: %v", err)
		}
		return
	}
	if version != 13 {
		t.Errorf(
			"refusing unexpected empty-marker cleanup version=%d",
			version,
		)
		return
	}
	if err := runner.instance.Migrate(14); err != nil {
		t.Errorf("restore empty-marker migration database to v14: %v", err)
		return
	}
	version, dirty, err = runner.Version()
	if err != nil || version != 14 || dirty {
		t.Errorf(
			"empty-marker cleanup ended version=%d dirty=%t err=%v",
			version,
			dirty,
			err,
		)
		return
	}
	if err := initialAdminTOTPMarkerEmptyError(ctx, runner.database); err != nil {
		t.Errorf("empty-marker cleanup produced permanent evidence: %v", err)
	}
}

func seedUsedInitialAdminTOTPMigrationPrincipals(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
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
			'initial-admin-totp-migration',
			'initial-admin-totp-migration@example.invalid',
			'$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
			'ACTIVE',
			true
		)
	`, initialAdminTOTPMigrationUserID); err != nil {
		t.Fatalf("seed used-marker user: %v", err)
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
			decode(repeat('e1', 48), 'hex'),
			decode(repeat('e2', 12), 'hex'),
			1,
			'ACTIVE',
			statement_timestamp()
		)
	`, initialAdminTOTPMigrationMethodID,
		initialAdminTOTPMigrationUserID); err != nil {
		t.Fatalf("seed used-marker MFA method: %v", err)
	}
	if err := transaction.Commit(); err != nil {
		t.Fatalf("commit used-marker principal fixture: %v", err)
	}
}

func beginUsedInitialAdminTOTPMigrationMarker(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) *sql.Tx {
	t.Helper()
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Mirror activation's table order: it locks the bootstrap singleton before
	// it inserts the permanent marker. The downgrade must wait at its first
	// ACCESS EXCLUSIVE lock, then observe the committed marker.
	if _, err := transaction.ExecContext(ctx, `
		LOCK TABLE auth.bootstrap_initialization IN ROW SHARE MODE
	`); err != nil {
		_ = transaction.Rollback()
		t.Fatalf("lock bootstrap marker for activation race: %v", err)
	}
	if _, err := transaction.ExecContext(ctx, `
		INSERT INTO auth.initial_admin_mfa_enrollments (
			singleton,
			initial_user_id,
			mfa_method_id,
			enrollment_method,
			activated_at,
			evidence_source,
			evidence
		)
		VALUES (
			true,
			$1::uuid,
			$2::uuid,
			'TOTP',
			statement_timestamp(),
			'MIGRATION_ACTIVE_TOTP',
			$3::jsonb
		)
	`, initialAdminTOTPMigrationUserID,
		initialAdminTOTPMigrationMethodID,
		initialAdminTOTPMigrationEvidence); err != nil {
		_ = transaction.Rollback()
		t.Fatalf("seed permanent enrollment marker: %v", err)
	}
	return transaction
}

func assertInitialAdminTOTPDownLockOrder(
	t *testing.T,
	migrationDirectory string,
) {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join(
		migrationDirectory,
		"000014_initial_admin_totp_enrollment.down.sql",
	))
	if err != nil {
		t.Fatalf("read v14 down migration for lock-order assertion: %v", err)
	}
	sqlText := string(contents)
	bootstrapLock := strings.Index(
		sqlText,
		"LOCK TABLE auth.bootstrap_initialization IN ACCESS EXCLUSIVE MODE;",
	)
	markerLock := strings.Index(
		sqlText,
		"LOCK TABLE auth.initial_admin_mfa_enrollments IN ACCESS EXCLUSIVE MODE;",
	)
	markerCheck := strings.Index(
		sqlText,
		"DO $refuse_used_initial_admin_totp_downgrade$",
	)
	if bootstrapLock < 0 ||
		markerLock < 0 ||
		markerCheck < 0 ||
		bootstrapLock >= markerLock ||
		markerLock >= markerCheck {
		t.Fatalf(
			"v14 down lock order is unsafe: bootstrap=%d marker=%d check=%d",
			bootstrapLock,
			markerLock,
			markerCheck,
		)
	}
}

func assertInitialAdminTOTPActivationTransactionFailsAfterDown(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	const transactionUserID = "00000000-0000-7000-8000-000000001e11"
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
			'initial-admin-totp-down-race',
			'initial-admin-totp-down-race@example.invalid',
			'$argon2id$v=19$m=65536,t=3,p=2$0123456789abcdef$0123456789abcdef0123456789abcdef',
			'ACTIVE',
			false
		)
	`, transactionUserID); err != nil {
		t.Fatalf("seed post-down transaction sentinel: %v", err)
	}
	if _, err := transaction.ExecContext(ctx, `
		SELECT *
		FROM auth.activate_initial_super_admin_totp(
			'00000000-0000-7000-8000-000000001e12'::uuid,
			1,
			decode(repeat('e3', 36), 'hex'),
			decode(repeat('e4', 12), 'hex'),
			1,
			floor(
				extract(epoch FROM statement_timestamp()) / 30
			)::bigint
		)
	`); err == nil {
		t.Fatal("post-down activation unexpectedly remained callable")
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatalf("roll back failed post-down activation transaction: %v", err)
	}

	var sentinelCount int
	if err := database.QueryRowContext(ctx, `
		SELECT count(*)::integer
		FROM auth.users
		WHERE id = $1::uuid
	`, transactionUserID).Scan(&sentinelCount); err != nil {
		t.Fatalf("inspect post-down transaction rollback: %v", err)
	}
	if sentinelCount != 0 {
		t.Fatalf(
			"failed post-down activation transaction retained %d sentinel rows",
			sentinelCount,
		)
	}
}

func recoverUsedInitialAdminTOTPMigrationFixture(
	ctx context.Context,
	runner *Runner,
	refusalObserved bool,
) error {
	version, dirty, err := runner.Version()
	if err != nil {
		return fmt.Errorf("read used-marker recovery version: %w", err)
	}
	if dirty {
		if !refusalObserved {
			return fmt.Errorf(
				"refusing to force dirty migration without verified marker refusal; version=%d",
				version,
			)
		}
		if err := runner.instance.Force(14); err != nil {
			return fmt.Errorf("force refused migration metadata to v14: %w", err)
		}
	} else if version != 14 {
		return fmt.Errorf(
			"refusing used-marker cleanup at unexpected clean version=%d",
			version,
		)
	}

	version, dirty, err = runner.Version()
	if err != nil {
		return fmt.Errorf("read forced used-marker migration version: %w", err)
	}
	if version != 14 || dirty {
		return fmt.Errorf(
			"used-marker metadata recovery ended version=%d dirty=%t",
			version,
			dirty,
		)
	}
	if err := usedInitialAdminTOTPMigrationFixtureExactError(
		ctx,
		runner.database,
	); err != nil {
		return err
	}

	transaction, err := runner.database.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin permanent marker fixture cleanup: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	if _, err := transaction.ExecContext(
		ctx,
		`SET LOCAL ROLE w2cpay_table_owner`,
	); err != nil {
		return fmt.Errorf("assume table owner for marker cleanup: %w", err)
	}
	if _, err := transaction.ExecContext(ctx, `
		ALTER TABLE auth.initial_admin_mfa_enrollments
		    DISABLE TRIGGER trg_initial_admin_mfa_enrollment_immutable
	`); err != nil {
		return fmt.Errorf("temporarily disable exact marker trigger: %w", err)
	}
	result, err := transaction.ExecContext(ctx, `
		DELETE FROM auth.initial_admin_mfa_enrollments
		WHERE singleton
		  AND initial_user_id = $1::uuid
		  AND mfa_method_id = $2::uuid
		  AND enrollment_method = 'TOTP'
		  AND evidence_source = 'MIGRATION_ACTIVE_TOTP'
		  AND evidence = $3::jsonb
	`, initialAdminTOTPMigrationUserID,
		initialAdminTOTPMigrationMethodID,
		initialAdminTOTPMigrationEvidence)
	if err != nil {
		return fmt.Errorf("delete exact permanent marker fixture: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count deleted permanent marker fixture: %w", err)
	}
	if deleted != 1 {
		return fmt.Errorf(
			"permanent marker cleanup deleted %d rows; want exactly 1",
			deleted,
		)
	}
	if _, err := transaction.ExecContext(ctx, `
		ALTER TABLE auth.initial_admin_mfa_enrollments
		    ENABLE ALWAYS TRIGGER trg_initial_admin_mfa_enrollment_immutable
	`); err != nil {
		return fmt.Errorf("restore permanent marker ALWAYS trigger: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit permanent marker fixture cleanup: %w", err)
	}

	if err := initialAdminTOTPMarkerTriggerAlwaysError(
		ctx,
		runner.database,
	); err != nil {
		return err
	}
	if err := initialAdminTOTPMarkerEmptyError(ctx, runner.database); err != nil {
		return err
	}

	transaction, err = runner.database.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin used-marker user cleanup: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	result, err = transaction.ExecContext(ctx, `
		DELETE FROM auth.user_mfa_methods
		WHERE id = $1::uuid
		  AND user_id = $2::uuid
	`, initialAdminTOTPMigrationMethodID, initialAdminTOTPMigrationUserID)
	if err != nil {
		return fmt.Errorf("delete used-marker MFA method fixture: %w", err)
	}
	deleted, err = result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count deleted used-marker MFA method: %w", err)
	}
	if deleted != 1 {
		return fmt.Errorf(
			"used-marker MFA cleanup deleted %d rows; want exactly 1",
			deleted,
		)
	}
	result, err = transaction.ExecContext(ctx, `
		DELETE FROM auth.users
		WHERE id = $1::uuid
		  AND username = 'initial-admin-totp-migration'
		  AND email = 'initial-admin-totp-migration@example.invalid'
	`, initialAdminTOTPMigrationUserID)
	if err != nil {
		return fmt.Errorf("delete used-marker user fixture: %w", err)
	}
	deleted, err = result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count deleted used-marker user: %w", err)
	}
	if deleted != 1 {
		return fmt.Errorf(
			"used-marker user cleanup deleted %d rows; want exactly 1",
			deleted,
		)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit used-marker user cleanup: %w", err)
	}

	version, dirty, err = runner.Version()
	if err != nil {
		return fmt.Errorf("read final used-marker cleanup version: %w", err)
	}
	if version != 14 || dirty {
		return fmt.Errorf(
			"used-marker cleanup ended version=%d dirty=%t",
			version,
			dirty,
		)
	}
	return nil
}

func assertUsedInitialAdminTOTPMigrationFixture(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	if err := usedInitialAdminTOTPMigrationFixtureExactError(
		ctx,
		database,
	); err != nil {
		t.Fatal(err)
	}
}

func usedInitialAdminTOTPMigrationFixtureExactError(
	ctx context.Context,
	database *sql.DB,
) error {
	var total, exact int
	if err := database.QueryRowContext(ctx, `
		SELECT
			count(*)::integer,
			count(*) FILTER (
				WHERE singleton
				  AND initial_user_id = $1::uuid
				  AND mfa_method_id = $2::uuid
				  AND enrollment_method = 'TOTP'
				  AND activated_at IS NOT NULL
				  AND evidence_source = 'MIGRATION_ACTIVE_TOTP'
				  AND evidence = $3::jsonb
			)::integer
		FROM auth.initial_admin_mfa_enrollments
	`, initialAdminTOTPMigrationUserID,
		initialAdminTOTPMigrationMethodID,
		initialAdminTOTPMigrationEvidence).Scan(&total, &exact); err != nil {
		return fmt.Errorf("inspect permanent marker fixture: %w", err)
	}
	if total != 1 || exact != 1 {
		return fmt.Errorf(
			"refusing marker cleanup: total rows=%d exact fixture rows=%d",
			total,
			exact,
		)
	}
	return nil
}

func assertInitialAdminTOTPMarkerEmpty(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	if err := initialAdminTOTPMarkerEmptyError(ctx, database); err != nil {
		t.Fatal(err)
	}
}

func initialAdminTOTPMarkerEmptyError(
	ctx context.Context,
	database *sql.DB,
) error {
	var relationExists bool
	var markerCount int
	if err := database.QueryRowContext(ctx, `
		SELECT
			to_regclass('auth.initial_admin_mfa_enrollments') IS NOT NULL,
			CASE
				WHEN to_regclass(
					'auth.initial_admin_mfa_enrollments'
				) IS NULL THEN -1
				ELSE (
					SELECT count(*)::integer
					FROM auth.initial_admin_mfa_enrollments
				)
			END
	`).Scan(&relationExists, &markerCount); err != nil {
		return fmt.Errorf("inspect initial-admin TOTP marker: %w", err)
	}
	if !relationExists {
		return fmt.Errorf("initial-admin TOTP marker table is absent")
	}
	if markerCount != 0 {
		return fmt.Errorf(
			"initial-admin TOTP marker has %d rows; want empty",
			markerCount,
		)
	}
	return nil
}

func assertInitialAdminTOTPMarkerTriggerAlways(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	if err := initialAdminTOTPMarkerTriggerAlwaysError(ctx, database); err != nil {
		t.Fatal(err)
	}
}

func initialAdminTOTPMarkerTriggerAlwaysError(
	ctx context.Context,
	database *sql.DB,
) error {
	var enabled string
	if err := database.QueryRowContext(ctx, `
		SELECT trigger.tgenabled::text
		FROM pg_catalog.pg_trigger AS trigger
		WHERE trigger.tgrelid =
		      'auth.initial_admin_mfa_enrollments'::regclass
		  AND trigger.tgname =
		      'trg_initial_admin_mfa_enrollment_immutable'
		  AND NOT trigger.tgisinternal
	`).Scan(&enabled); err != nil {
		return fmt.Errorf("inspect permanent marker trigger: %w", err)
	}
	if enabled != "A" {
		return fmt.Errorf(
			"permanent marker trigger mode=%q; want ALWAYS",
			enabled,
		)
	}
	return nil
}

func assertInitialAdminTOTPBoundaryAbsent(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	var markerTable, loadFunction, activateFunction, guardFunction bool
	if err := database.QueryRowContext(ctx, `
		SELECT
			to_regclass('auth.initial_admin_mfa_enrollments') IS NOT NULL,
			to_regprocedure(
				'auth.load_initial_super_admin_totp_enrollment()'
			) IS NOT NULL,
			to_regprocedure(
				'auth.activate_initial_super_admin_totp(uuid,bigint,bytea,bytea,integer,bigint)'
			) IS NOT NULL,
			to_regprocedure(
				'auth.guard_initial_admin_mfa_enrollment_immutable()'
			) IS NOT NULL
	`).Scan(
		&markerTable,
		&loadFunction,
		&activateFunction,
		&guardFunction,
	); err != nil {
		t.Fatal(err)
	}
	if markerTable || loadFunction || activateFunction || guardFunction {
		t.Fatalf(
			"v13 retained v14 boundary: table=%t load=%t activate=%t guard=%t",
			markerTable,
			loadFunction,
			activateFunction,
			guardFunction,
		)
	}
}

func assertInitialAdminTOTPFunctionACLs(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	cases := []struct {
		identity        string
		owner           string
		securityDefiner bool
		grantees        []string
	}{
		{
			identity:        "auth.load_initial_super_admin_totp_enrollment()",
			owner:           "w2cpay_state_owner",
			securityDefiner: true,
			grantees:        []string{"w2cpay_bootstrap"},
		},
		{
			identity:        "auth.activate_initial_super_admin_totp(uuid,bigint,bytea,bytea,integer,bigint)",
			owner:           "w2cpay_state_owner",
			securityDefiner: true,
			grantees:        []string{"w2cpay_bootstrap"},
		},
		{
			identity:        "auth.guard_initial_admin_mfa_enrollment_immutable()",
			owner:           "w2cpay_table_owner",
			securityDefiner: false,
			grantees:        nil,
		},
	}
	for _, testCase := range cases {
		var owner string
		var securityDefiner bool
		if err := database.QueryRowContext(ctx, `
			SELECT owner.rolname, proc.prosecdef
			FROM pg_catalog.pg_proc AS proc
			JOIN pg_catalog.pg_roles AS owner ON owner.oid = proc.proowner
			WHERE proc.oid = to_regprocedure($1)
		`, testCase.identity).Scan(&owner, &securityDefiner); err != nil {
			t.Fatalf("inspect function %s: %v", testCase.identity, err)
		}
		if owner != testCase.owner ||
			securityDefiner != testCase.securityDefiner {
			t.Fatalf(
				"function %s owner=%s security_definer=%t; want %s/%t",
				testCase.identity,
				owner,
				securityDefiner,
				testCase.owner,
				testCase.securityDefiner,
			)
		}

		rows, err := database.QueryContext(ctx, `
			WITH target AS (
				SELECT proc.proowner, proc.proacl
				FROM pg_catalog.pg_proc AS proc
				WHERE proc.oid = to_regprocedure($1)
			)
			SELECT
				COALESCE(grantee.rolname, 'PUBLIC'),
				privilege.privilege_type,
				privilege.is_grantable
			FROM target
			CROSS JOIN LATERAL pg_catalog.aclexplode(
				COALESCE(
					target.proacl,
					pg_catalog.acldefault('f', target.proowner)
				)
			) AS privilege
			LEFT JOIN pg_catalog.pg_roles AS grantee
			  ON grantee.oid = privilege.grantee
			WHERE privilege.grantee <> target.proowner
			ORDER BY 1, 2, 3
		`, testCase.identity)
		if err != nil {
			t.Fatalf("read ACL for %s: %v", testCase.identity, err)
		}
		var actualGrantees []string
		for rows.Next() {
			var grantee, privilege string
			var grantable bool
			if err := rows.Scan(&grantee, &privilege, &grantable); err != nil {
				_ = rows.Close()
				t.Fatalf("scan ACL for %s: %v", testCase.identity, err)
			}
			if privilege != "EXECUTE" || grantable {
				_ = rows.Close()
				t.Fatalf(
					"unsafe ACL for %s: %s %s grantable=%t",
					testCase.identity,
					grantee,
					privilege,
					grantable,
				)
			}
			actualGrantees = append(actualGrantees, grantee)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			t.Fatalf("iterate ACL for %s: %v", testCase.identity, err)
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close ACL rows for %s: %v", testCase.identity, err)
		}
		if len(actualGrantees) != len(testCase.grantees) {
			t.Fatalf(
				"ACL for %s grantees=%v; want %v",
				testCase.identity,
				actualGrantees,
				testCase.grantees,
			)
		}
		for index := range actualGrantees {
			if actualGrantees[index] != testCase.grantees[index] {
				t.Fatalf(
					"ACL for %s grantees=%v; want %v",
					testCase.identity,
					actualGrantees,
					testCase.grantees,
				)
			}
		}
	}
}

func assertAdminHTTPBoundaryMigrationFixtureAbsent(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()
	if err := adminHTTPBoundaryMigrationFixtureAbsentError(
		ctx,
		database,
	); err != nil {
		t.Fatal(err)
	}
}

func adminHTTPBoundaryMigrationFixtureAbsentError(
	ctx context.Context,
	database *sql.DB,
) error {
	var userCount, methodCount, challengeCount, sessionCount, tokenCount int
	if err := database.QueryRowContext(ctx, `
		SELECT
			(
				SELECT count(*)::integer
				FROM auth.users
				WHERE id = $1::uuid
			),
			(
				SELECT count(*)::integer
				FROM auth.user_mfa_methods
				WHERE user_id = $1::uuid
			),
			(
				SELECT count(*)::integer
				FROM auth.mfa_challenges
				WHERE user_id = $1::uuid
			),
			(
				SELECT count(*)::integer
				FROM auth.auth_sessions
				WHERE user_id = $1::uuid
			),
			(
				SELECT count(*)::integer
				FROM auth.auth_refresh_tokens AS token
				JOIN auth.auth_sessions AS session
				  ON session.id = token.session_id
				WHERE session.user_id = $1::uuid
			)
	`, adminHTTPBoundaryMigrationUserID).Scan(
		&userCount,
		&methodCount,
		&challengeCount,
		&sessionCount,
		&tokenCount,
	); err != nil {
		return fmt.Errorf("inspect HTTP boundary fixture cleanup: %w", err)
	}
	if userCount != 0 ||
		methodCount != 0 ||
		challengeCount != 0 ||
		sessionCount != 0 ||
		tokenCount != 0 {
		return fmt.Errorf(
			"HTTP boundary fixture remains user=%d method=%d challenge=%d session=%d token=%d",
			userCount,
			methodCount,
			challengeCount,
			sessionCount,
			tokenCount,
		)
	}
	return nil
}
