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

func TestChainWatcherQuiescencePostgresIntegration(t *testing.T) {
	adminURL := os.Getenv("W2CPAY_TEST_QUIESCE_DATABASE_URL")
	watcherURL := os.Getenv("W2CPAY_TEST_QUIESCE_WATCHER_URL")
	if adminURL == "" || watcherURL == "" {
		t.Skip(
			"W2CPAY_TEST_QUIESCE_DATABASE_URL and " +
				"W2CPAY_TEST_QUIESCE_WATCHER_URL are not configured",
		)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	adminDatabase, err := sql.Open("pgx", adminURL)
	if err != nil {
		t.Fatal("open chain Watcher quiescence integration database")
	}
	adminDatabase.SetMaxOpenConns(2)
	adminDatabase.SetMaxIdleConns(1)
	if err := adminDatabase.PingContext(ctx); err != nil {
		_ = adminDatabase.Close()
		t.Fatal("ping chain Watcher quiescence integration database")
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cleanupCancel()
		if _, restoreErr := adminDatabase.ExecContext(
			cleanupCtx,
			`ALTER ROLE w2cpay_watcher_login LOGIN`,
		); restoreErr != nil {
			t.Errorf("restore chain Watcher integration LOGIN role")
		}
		var roleRestored bool
		if restoreErr := adminDatabase.QueryRowContext(cleanupCtx, `
			SELECT
				COUNT(*) = 1
					AND COALESCE(bool_and(role.rolcanlogin), false)
			FROM pg_catalog.pg_roles AS role
			WHERE role.rolname = 'w2cpay_watcher_login'
		`).Scan(&roleRestored); restoreErr != nil || !roleRestored {
			t.Errorf("verify restored chain Watcher LOGIN role")
		}
		_ = adminDatabase.Close()
	})

	if _, err := adminDatabase.ExecContext(
		ctx,
		`ALTER ROLE w2cpay_watcher_login LOGIN`,
	); err != nil {
		t.Fatal("enable chain Watcher integration login")
	}

	watcherDatabase, watcherConnection, watcherPID :=
		openQuiescenceRuntimeConnection(t, ctx, watcherURL)
	t.Cleanup(func() {
		_ = watcherConnection.Close()
		_ = watcherDatabase.Close()
	})

	var matchingBackends int
	if err := adminDatabase.QueryRowContext(ctx, `
		SELECT COUNT(*)::integer
		FROM pg_catalog.pg_stat_activity
		WHERE pid = $1
		  AND usename = 'w2cpay_watcher_login'
	`, watcherPID).Scan(&matchingBackends); err != nil {
		t.Fatal("inspect chain Watcher integration backend")
	}
	if matchingBackends != 1 {
		t.Fatal("Watcher URL does not target the managed login on this cluster")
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
	if err := runner.QuiesceChainWatcher(quiesceCtx); err != nil {
		quiesceCancel()
		t.Fatalf("quiesce chain Watcher: %v", err)
	}
	quiesceCancel()

	assertChainWatcherPostgresQuiesced(t, ctx, adminDatabase)

	// The command remains safe when the role is already NOLOGIN and no backend
	// survives.
	secondCtx, secondCancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	if err := runner.QuiesceChainWatcher(secondCtx); err != nil {
		secondCancel()
		t.Fatalf("repeat chain Watcher quiescence: %v", err)
	}
	secondCancel()

	_ = watcherConnection.Close()
	_ = watcherDatabase.Close()
	assertRuntimeLoginRejected(t, watcherURL)
}

func assertChainWatcherPostgresQuiesced(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) {
	t.Helper()

	var roleExists bool
	var loginDisabled bool
	var activeBackends int
	if err := database.QueryRowContext(ctx, `
		SELECT
			COUNT(*) = 1,
			(
				COUNT(*) = 1
					AND COALESCE(bool_and(NOT role.rolcanlogin), false)
			),
			(
				SELECT COUNT(*)::integer
				FROM pg_catalog.pg_stat_activity
				WHERE usename = 'w2cpay_watcher_login'
			)
		FROM pg_catalog.pg_roles AS role
		WHERE role.rolname = 'w2cpay_watcher_login'
	`).Scan(
		&roleExists,
		&loginDisabled,
		&activeBackends,
	); err != nil {
		t.Fatal("inspect chain Watcher quiescence")
	}
	if !roleExists || !loginDisabled || activeBackends != 0 {
		t.Fatalf(
			"role_exists=%t login_disabled=%t active_backends=%d; "+
				"want true/true/0",
			roleExists,
			loginDisabled,
			activeBackends,
		)
	}
}
