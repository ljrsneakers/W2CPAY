package migration

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestAdminAuthQuiescencePostgresIntegration(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_TEST_QUIESCE_DATABASE_URL")
	apiURL := os.Getenv("W2CPAY_TEST_QUIESCE_API_URL")
	authURL := os.Getenv("W2CPAY_TEST_QUIESCE_AUTH_URL")
	if adminURL == "" || apiURL == "" || authURL == "" {
		t.Skip(
			"W2CPAY_TEST_QUIESCE_DATABASE_URL, " +
				"W2CPAY_TEST_QUIESCE_API_URL, and " +
				"W2CPAY_TEST_QUIESCE_AUTH_URL are not configured",
		)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminDatabase, err := sql.Open("pgx", adminURL)
	if err != nil {
		t.Fatal("open quiescence integration database")
	}
	adminDatabase.SetMaxOpenConns(2)
	adminDatabase.SetMaxIdleConns(1)
	if err := adminDatabase.PingContext(ctx); err != nil {
		_ = adminDatabase.Close()
		t.Fatal("ping quiescence integration database")
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cleanupCancel()
		if _, restoreErr := adminDatabase.ExecContext(
			cleanupCtx,
			`ALTER ROLE w2cpay_api_login LOGIN`,
		); restoreErr != nil {
			t.Errorf("restore API integration LOGIN role")
		}
		if _, restoreErr := adminDatabase.ExecContext(
			cleanupCtx,
			`ALTER ROLE w2cpay_auth_login LOGIN`,
		); restoreErr != nil {
			t.Errorf("restore Auth integration LOGIN role")
		}
		var rolesRestored bool
		if restoreErr := adminDatabase.QueryRowContext(cleanupCtx, `
			SELECT
				COUNT(*) = 2
				AND COALESCE(bool_and(role.rolcanlogin), false)
			FROM pg_catalog.pg_roles AS role
			WHERE role.rolname IN (
				'w2cpay_api_login',
				'w2cpay_auth_login'
			)
		`).Scan(&rolesRestored); restoreErr != nil || !rolesRestored {
			t.Errorf("verify restored administrator authentication LOGIN roles")
		}
		_ = adminDatabase.Close()
	})

	if _, err := adminDatabase.ExecContext(
		ctx,
		`ALTER ROLE w2cpay_api_login LOGIN`,
	); err != nil {
		t.Fatal("enable API integration login")
	}
	if _, err := adminDatabase.ExecContext(
		ctx,
		`ALTER ROLE w2cpay_auth_login LOGIN`,
	); err != nil {
		t.Fatal("enable Auth integration login")
	}

	apiDatabase, apiConnection, apiPID := openQuiescenceRuntimeConnection(
		t,
		ctx,
		apiURL,
	)
	t.Cleanup(func() {
		_ = apiConnection.Close()
		_ = apiDatabase.Close()
	})
	authDatabase, authConnection, authPID := openQuiescenceRuntimeConnection(
		t,
		ctx,
		authURL,
	)
	t.Cleanup(func() {
		_ = authConnection.Close()
		_ = authDatabase.Close()
	})

	var matchingBackends int
	if err := adminDatabase.QueryRowContext(ctx, `
		SELECT COUNT(*)::integer
		FROM pg_catalog.pg_stat_activity
		WHERE (
			pid = $1
			AND usename = 'w2cpay_api_login'
		) OR (
			pid = $2
			AND usename = 'w2cpay_auth_login'
		)
	`, apiPID, authPID).Scan(&matchingBackends); err != nil {
		t.Fatal("inspect runtime integration backends")
	}
	if matchingBackends != 2 {
		t.Fatalf(
			"runtime URLs do not target both managed logins on this test cluster",
		)
	}

	runner, err := Open(
		ctx,
		adminURL,
		filepath.Join("..", "..", "..", "migrations"),
	)
	if err != nil {
		t.Fatal("open integration migration runner")
	}
	t.Cleanup(func() { _ = runner.Close() })

	quiesceCtx, quiesceCancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	if err := runner.QuiesceAdminAuth(quiesceCtx); err != nil {
		quiesceCancel()
		t.Fatalf("quiesce administrator authentication: %v", err)
	}
	quiesceCancel()

	assertAdminAuthPostgresQuiesced(t, ctx, adminDatabase)

	// The command is intentionally idempotent. Re-running it with both roles
	// already disabled and no surviving backends must remain successful.
	secondCtx, secondCancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	if err := runner.QuiesceAdminAuth(secondCtx); err != nil {
		secondCancel()
		t.Fatalf("repeat administrator authentication quiescence: %v", err)
	}
	secondCancel()

	_ = apiConnection.Close()
	_ = authConnection.Close()
	_ = apiDatabase.Close()
	_ = authDatabase.Close()
	assertRuntimeLoginRejected(t, apiURL)
	assertRuntimeLoginRejected(t, authURL)
}

func openQuiescenceRuntimeConnection(
	t *testing.T,
	ctx context.Context,
	databaseURL string,
) (*sql.DB, *sql.Conn, int) {
	t.Helper()

	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal("open runtime integration database")
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(0)
	connection, err := database.Conn(ctx)
	if err != nil {
		_ = database.Close()
		t.Fatal("connect runtime integration database")
	}
	var pid int
	if err := connection.QueryRowContext(
		ctx,
		`SELECT pg_catalog.pg_backend_pid()`,
	).Scan(&pid); err != nil {
		_ = connection.Close()
		_ = database.Close()
		t.Fatal("read runtime integration backend")
	}
	return database, connection, pid
}

func assertAdminAuthPostgresQuiesced(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()

	var rolesDisabled bool
	var activeBackends int
	if err := database.QueryRowContext(ctx, `
		SELECT
			COUNT(*) = 2
				AND COALESCE(bool_and(NOT role.rolcanlogin), false),
			(
				SELECT COUNT(*)::integer
				FROM pg_catalog.pg_stat_activity
				WHERE usename IN (
					'w2cpay_api_login',
					'w2cpay_auth_login'
				)
			)
		FROM pg_catalog.pg_roles AS role
		WHERE role.rolname IN (
			'w2cpay_api_login',
			'w2cpay_auth_login'
		)
	`).Scan(&rolesDisabled, &activeBackends); err != nil {
		t.Fatal("inspect administrator authentication quiescence")
	}
	if !rolesDisabled || activeBackends != 0 {
		t.Fatalf(
			"roles_disabled=%t active_backends=%d; want true/0",
			rolesDisabled,
			activeBackends,
		)
	}
}

func assertRuntimeLoginRejected(t *testing.T, databaseURL string) {
	t.Helper()

	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal("open disabled runtime login")
	}
	defer database.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := database.PingContext(ctx); err == nil {
		t.Fatal("disabled runtime role unexpectedly established a new backend")
	}
}
