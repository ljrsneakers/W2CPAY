package paymentreconcilerv2pg

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const resolverFixtureSchema = "m55_locked_resolver_fixture"

func TestLockedResolverPostgres16FreshSnapshot(t *testing.T) {
	if os.Getenv("W2CPAY_RUN_M55_LOCKED_RESOLVER_INTEGRATION") != "1" {
		t.Skip("explicit locked resolver opt-in required")
	}
	dsn := os.Getenv("W2CPAY_TEST_M55_LOCKED_RESOLVER_DATABASE_URL")
	if dsn == "" {
		t.Fatal("fixture DSN required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	writer := connectResolverFixture(t, ctx, dsn)
	defer writer.Close(context.Background())
	observer := connectResolverFixture(t, ctx, dsn)
	defer observer.Close(context.Background())
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 1
	var resolverPID atomic.Int64
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		var pid int64
		err := c.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid)
		resolverPID.Store(pid)
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err = pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	resolver, err := newLockedResolverSQL(poolResolverBackend{pool},
		`SELECT m55_locked_resolver_fixture.lock_paid_reconciliation_request_v2($1::uuid)`,
		`SELECT * FROM m55_locked_resolver_fixture.resolve_paid_reconciliation_v2($1::uuid)`)
	if err != nil {
		t.Fatal(err)
	}

	writerPID := backendPID(t, ctx, writer)
	observerPID := backendPID(t, ctx, observer)
	if writerPID == observerPID || writerPID == resolverPID.Load() || observerPID == resolverPID.Load() {
		t.Fatal("writer, observer, and resolver must use distinct PostgreSQL backends")
	}

	t.Run("writer_commit_found", func(t *testing.T) {
		resolverRace(t, ctx, writer, observer, resolver, resolverPID.Load(), "84000000-0000-7000-8000-000000008401", true)
	})
	t.Run("writer_rollback_absent", func(t *testing.T) {
		resolverRace(t, ctx, writer, observer, resolver, resolverPID.Load(), "84000000-0000-7000-8000-000000008402", false)
	})
	t.Run("one_statement_snapshot_is_stale", func(t *testing.T) {
		oneStatementStaleSnapshot(t, ctx, dsn, writer, observer, resolver, "84000000-0000-7000-8000-000000008407")
	})

	for _, tc := range []struct{ mode, id string }{
		{"TAMPER_PROOF", "84000000-0000-7000-8000-000000000003"},
		{"BAD_ABSENT_NULL", "84000000-0000-7000-8000-000000000004"},
		{"DUPLICATE_ROW", "84000000-0000-7000-8000-000000000003"},
	} {
		t.Run(strings.ToLower(tc.mode), func(t *testing.T) {
			if _, err = observer.Exec(ctx, `SELECT m55_locked_resolver_fixture.set_fault_v1($1)`, tc.mode); err != nil {
				t.Fatal(err)
			}
			defer observer.Exec(context.Background(), `SELECT m55_locked_resolver_fixture.set_fault_v1('NONE')`)
			if _, err = resolver.Resolve(ctx, resolverID(t, tc.id), 10); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("wanted invalid contract, got %v", err)
			}
		})
	}
	t.Run("timeout_and_connection_reuse", func(t *testing.T) {
		resolverInterrupted(t, ctx, writer, observer, resolver, resolverPID.Load(), "84000000-0000-7000-8000-000000008405", false)
		assertResolverReusable(t, ctx, resolver)
	})
	t.Run("cancel_and_connection_reuse", func(t *testing.T) {
		resolverInterrupted(t, ctx, writer, observer, resolver, resolverPID.Load(), "84000000-0000-7000-8000-000000008406", true)
		assertResolverReusable(t, ctx, resolver)
	})
	t.Run("live_connection_loss_is_unknown_and_recovers", func(t *testing.T) {
		oldPID := resolverPID.Load()
		resolverConnectionLoss(t, ctx, writer, observer, resolver, oldPID, "84000000-0000-7000-8000-000000008408")
		assertResolverReusable(t, ctx, resolver)
		if resolverPID.Load() == oldPID {
			t.Fatal("pool did not replace terminated resolver backend")
		}
	})
	t.Run("repeat_call", func(t *testing.T) {
		assertResolverReusable(t, ctx, resolver)
		assertResolverReusable(t, ctx, resolver)
	})
	if got := pool.Stat().AcquiredConns(); got != 0 {
		t.Fatalf("resolver pool leaked %d acquired connection(s)", got)
	}
}

func connectResolverFixture(t *testing.T, ctx context.Context, dsn string) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func backendPID(t *testing.T, ctx context.Context, c *pgx.Conn) int64 {
	t.Helper()
	var pid int64
	if err := c.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}

func resolverID(t *testing.T, s string) RequestID {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		t.Fatal("bad fixture id")
	}
	var id RequestID
	copy(id[:], b)
	return id
}

type resolverRaceResult struct {
	r M29V2Resolution
	e error
}

func resolverRace(t *testing.T, ctx context.Context, writer, observer *pgx.Conn, resolver *LockedResolver, resolverPID int64, idText string, commit bool) {
	t.Helper()
	id := resolverID(t, idText)
	tx, err := writer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if err = tx.QueryRow(ctx, `SELECT m55_locked_resolver_fixture.writer_insert_ledger_v1($1::uuid)`, id.pgUUID()).Scan(new(int64)); err != nil {
		t.Fatal(err)
	}
	done := make(chan resolverRaceResult, 1)
	go func() {
		r, err := resolver.Resolve(ctx, id, 10)
		done <- resolverRaceResult{r, err}
	}()
	waitForAdvisoryBlock(t, ctx, observer, resolverPID, done)
	if commit {
		err = tx.Commit(ctx)
	} else {
		err = tx.Rollback(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.e != nil {
			t.Fatal(got.e)
		}
		if commit && (got.r.Status != M29V2Committed || got.r.Proof == nil) {
			t.Fatalf("wanted committed proof: %+v", got.r)
		}
		if !commit && (got.r.Status != M29V2Absent || got.r.Proof != nil) {
			t.Fatalf("wanted absent: %+v", got.r)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func waitForAdvisoryBlock(t *testing.T, ctx context.Context, observer *pgx.Conn, pid int64, done <-chan resolverRaceResult) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case got := <-done:
			t.Fatalf("resolver returned before writer release: %+v", got)
		case <-ticker.C:
			var blocked bool
			err := observer.QueryRow(ctx, `SELECT EXISTS (
SELECT 1 FROM pg_stat_activity a JOIN pg_locks l ON l.pid=a.pid
WHERE a.pid=$1 AND a.wait_event_type='Lock' AND l.locktype='advisory' AND NOT l.granted
) AND cardinality(pg_blocking_pids($1)) > 0`, pid).Scan(&blocked)
			if err != nil {
				t.Fatal(err)
			}
			if blocked {
				return
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func oneStatementStaleSnapshot(t *testing.T, ctx context.Context, dsn string, writer, observer *pgx.Conn, resolver *LockedResolver, idText string) {
	t.Helper()
	reader := connectResolverFixture(t, ctx, dsn)
	defer reader.Close(context.Background())
	readerPID := backendPID(t, ctx, reader)
	id := resolverID(t, idText)
	wtx, err := writer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer wtx.Rollback(context.Background())
	if err = wtx.QueryRow(ctx, `SELECT m55_locked_resolver_fixture.writer_insert_ledger_v1($1::uuid)`, id.pgUUID()).Scan(new(int64)); err != nil {
		t.Fatal(err)
	}
	rtx, err := reader.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer rtx.Rollback(context.Background())
	done := make(chan resolverRaceResult, 1)
	go func() {
		var found bool
		err := rtx.QueryRow(ctx, `SELECT m55_locked_resolver_fixture.one_statement_lock_and_resolve_negative_v1($1::uuid)`, id.pgUUID()).Scan(&found)
		status := M29V2Absent
		if found {
			status = M29V2Committed
		}
		done <- resolverRaceResult{r: M29V2Resolution{Status: status}, e: err}
	}()
	waitForAdvisoryBlock(t, ctx, observer, readerPID, done)
	if err = wtx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.e != nil || got.r.Status != M29V2Absent {
			t.Fatalf("negative control must retain stale ABSENT snapshot: %+v", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err = rtx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := resolver.Resolve(ctx, id, 10)
	if err != nil || got.Status != M29V2Committed || got.Proof == nil {
		t.Fatalf("two-statement resolver must refresh to COMMITTED: result=%+v err=%v", got, err)
	}
}

func resolverInterrupted(t *testing.T, ctx context.Context, writer, observer *pgx.Conn, resolver *LockedResolver, resolverPID int64, idText string, cancelNow bool) {
	t.Helper()
	id := resolverID(t, idText)
	tx, err := writer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if err = tx.QueryRow(ctx, `SELECT m55_locked_resolver_fixture.writer_insert_ledger_v1($1::uuid)`, id.pgUUID()).Scan(new(int64)); err != nil {
		t.Fatal(err)
	}
	duration := 500 * time.Millisecond
	callCtx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	done := make(chan resolverRaceResult, 1)
	go func() {
		got, resolveErr := resolver.Resolve(callCtx, id, 10)
		done <- resolverRaceResult{got, resolveErr}
	}()
	waitForAdvisoryBlock(t, ctx, observer, resolverPID, done)
	if cancelNow {
		cancel()
	}
	select {
	case got := <-done:
		err = got.e
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if cancelNow && !errors.Is(err, context.Canceled) {
		t.Fatalf("wanted canceled, got %v", err)
	}
	if !cancelNow && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wanted deadline, got %v", err)
	}
}

func assertResolverReusable(t *testing.T, ctx context.Context, resolver *LockedResolver) {
	t.Helper()
	got, err := resolver.Resolve(ctx, resolverID(t, "84000000-0000-7000-8000-000000000004"), 10)
	if err != nil || got.Status != M29V2Absent {
		t.Fatalf("resolver connection not reusable: result=%+v err=%v", got, err)
	}
}

func resolverConnectionLoss(t *testing.T, ctx context.Context, writer, observer *pgx.Conn, resolver *LockedResolver, resolverPID int64, idText string) {
	t.Helper()
	id := resolverID(t, idText)
	tx, err := writer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if err = tx.QueryRow(ctx, `SELECT m55_locked_resolver_fixture.writer_insert_ledger_v1($1::uuid)`, id.pgUUID()).Scan(new(int64)); err != nil {
		t.Fatal(err)
	}
	done := make(chan resolverRaceResult, 1)
	go func() {
		got, resolveErr := resolver.Resolve(ctx, id, 10)
		done <- resolverRaceResult{got, resolveErr}
	}()
	waitForAdvisoryBlock(t, ctx, observer, resolverPID, done)
	var terminated bool
	if err = observer.QueryRow(ctx, `SELECT pg_terminate_backend($1)`, resolverPID).Scan(&terminated); err != nil || !terminated {
		t.Fatalf("terminate resolver backend: terminated=%v err=%v", terminated, err)
	}
	select {
	case got := <-done:
		if got.e == nil || errors.Is(got.e, ErrInvalidContract) || strings.Contains(strings.ToLower(got.e.Error()), "connection") {
			t.Fatalf("connection loss must be redacted UNKNOWN: %v", got.e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
