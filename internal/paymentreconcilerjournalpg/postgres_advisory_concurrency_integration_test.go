package paymentreconcilerjournalpg

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

const advisorySchema = "m55_journal_concurrency_fixture"

func TestPostgres16JournalAtomicAdvisoryConcurrency(t *testing.T) {
	if os.Getenv("W2CPAY_RUN_M55_JOURNAL_ADVISORY_INTEGRATION") != "1" {
		t.Skip("explicit advisory integration opt-in required")
	}
	dsn := os.Getenv("W2CPAY_TEST_M55_JOURNAL_ADVISORY_DATABASE_URL")
	if dsn == "" {
		t.Fatal("fixture DSN required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	w := advisoryConnect(t, ctx, dsn)
	defer w.Close(context.Background())
	m := advisoryConnect(t, ctx, dsn)
	defer m.Close(context.Background())
	o := advisoryConnect(t, ctx, dsn)
	defer o.Close(context.Background())
	var wp0, mp0, op0 int
	if e := w.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&wp0); e != nil {
		t.Fatal(e)
	}
	if e := m.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&mp0); e != nil {
		t.Fatal(e)
	}
	if e := o.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&op0); e != nil {
		t.Fatal(e)
	}
	if wp0 == mp0 || wp0 == op0 || mp0 == op0 {
		t.Fatalf("backends not distinct: %d %d %d", wp0, mp0, op0)
	}
	var major int
	var db, guc string
	if e := o.QueryRow(ctx, `SELECT current_setting('server_version_num')::int/10000,current_database(),current_setting('w2cpay.fixture_mode',true)`).Scan(&major, &db, &guc); e != nil || major != 16 || db != "w2cpay_m55_journal_concurrency_fixture" || guc != "advisory_concurrency" {
		t.Fatalf("unsafe fixture target %d %q %q %v", major, db, guc, e)
	}
	cases := []struct {
		name, id, fn, state, status string
		commit                      bool
	}{{"requeue_commit", "82000000-0000-7000-8000-000000000201", "atomic_requeue_v1", "RESOLVING", "", true}, {"requeue_rollback", "82000000-0000-7000-8000-000000000202", "atomic_requeue_v1", "PENDING", "REQUEUED", false}, {"terminal_commit", "82000000-0000-7000-8000-000000000203", "atomic_terminal_v1", "RESOLVING", "", true}, {"terminal_rollback", "82000000-0000-7000-8000-000000000204", "atomic_terminal_v1", "TERMINAL", "TERMINALIZED", false}}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { advisoryScenario(t, ctx, w, m, o, c.id, c.fn, c.state, c.status, c.commit) })
	}
	t.Run("stale_fence_0205", func(t *testing.T) { advisoryStale(t, ctx, w, m, o, "82000000-0000-7000-8000-000000000205") })
}

func advisoryConnect(t *testing.T, ctx context.Context, dsn string) *pgx.Conn {
	t.Helper()
	c, e := pgx.Connect(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func advisoryToken(id string) [32]byte {
	return sha256.Sum256([]byte("W2CPAY_M55_FIXTURE_TOKEN|" + id))
}

type advisoryCall struct {
	request, status, state string
	err                    error
}

func advisoryScenario(t *testing.T, ctx context.Context, w, m, o *pgx.Conn, id, fn, wantState, wantStatus string, commit bool) {
	t.Helper()
	if _, e := o.Exec(ctx, `SELECT `+advisorySchema+`.reset_v1()`); e != nil {
		t.Fatal(e)
	}
	wt, e := w.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer wt.Rollback(context.Background())
	var wp, mp int
	if e = wt.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&wp); e != nil {
		t.Fatal(e)
	}
	if e = m.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&mp); e != nil {
		t.Fatal(e)
	}
	var key, expected int64
	if e = wt.QueryRow(ctx, `SELECT `+advisorySchema+`.writer_insert_ledger_v1($1::uuid,'writer')`, id).Scan(&key); e != nil {
		t.Fatal(e)
	}
	if e = o.QueryRow(ctx, `SELECT `+advisorySchema+`.request_key_v1($1::uuid)`, id).Scan(&expected); e != nil || key != expected {
		t.Fatalf("key=%d expected=%d err=%v", key, expected, e)
	}
	var writerJournalLocks int
	if e = o.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid=l.relation JOIN pg_namespace n ON n.oid=c.relnamespace WHERE l.pid=$1 AND n.nspname=$2 AND c.relname='journal_model'`, wp, advisorySchema).Scan(&writerJournalLocks); e != nil || writerJournalLocks != 0 {
		t.Fatalf("writer journal relation locks=%d err=%v", writerJournalLocks, e)
	}
	tok := advisoryToken(id)
	done := make(chan advisoryCall, 1)
	go func() {
		var r advisoryCall
		r.err = m.QueryRow(ctx, `SELECT request_id::text,status,journal_state FROM `+advisorySchema+`.`+fn+`($1::uuid,1,$2,1)`, id, tok[:]).Scan(&r.request, &r.status, &r.state)
		done <- r
	}()
	advisoryWaitEvidence(t, ctx, o, mp, wp, key, done)
	if commit {
		e = wt.Commit(ctx)
	} else {
		e = wt.Rollback(ctx)
	}
	if e != nil {
		t.Fatal(e)
	}
	select {
	case r := <-done:
		if commit {
			var pe *pgconn.PgError
			if !errors.As(r.err, &pe) || pe.Code != "55000" {
				t.Fatalf("want 55000 got %+v", r)
			}
		} else if r.err != nil || r.request != id || r.status != wantStatus || r.state != wantState {
			t.Fatalf("success mismatch %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("mutator did not return")
	}
	state, ledger, tokenLen, audit := advisoryState(t, ctx, o, id)
	if state != wantState || ledger != commit {
		t.Fatalf("state=%s ledger=%v", state, ledger)
	}
	if commit {
		if !tokenLen.Valid || tokenLen.Int32 != 32 || audit != 0 {
			t.Fatalf("commit token=%+v audit=%d", tokenLen, audit)
		}
	} else if tokenLen.Valid || audit != 1 {
		t.Fatalf("rollback-success token=%+v audit=%d", tokenLen, audit)
	}
}

func advisoryWaitEvidence(t *testing.T, ctx context.Context, o *pgx.Conn, mp, wp int, key int64, done <-chan advisoryCall) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var lastSame, lastBlocked, lastKey bool
	var lastWT, lastWE pgtype.Text
	var lastErr error
	for time.Now().Before(deadline) {
		select {
		case r := <-done:
			t.Fatalf("returned before writer release %+v", r)
		default:
		}
		var same, blocked, keyBound bool
		var wt, we pgtype.Text
		e := o.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks w JOIN pg_locks m USING(locktype,database,classid,objid,objsubid) WHERE w.pid=$2 AND w.locktype='advisory' AND w.granted AND m.pid=$1 AND NOT m.granted),$2=ANY(pg_blocking_pids($1)),EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=$2 AND l.locktype='advisory' AND l.granted AND ((l.classid::bigint<<32)+(l.objid::bigint&4294967295))=$3),wait_event_type,wait_event FROM pg_stat_activity WHERE pid=$1`, mp, wp, key).Scan(&same, &blocked, &keyBound, &wt, &we)
		lastSame, lastBlocked, lastKey, lastWT, lastWE, lastErr = same, blocked, keyBound, wt, we, e
		// PostgreSQL 16.14 reports the advisory wait_event value in lowercase.
		if e == nil && same && blocked && keyBound && wt.Valid && wt.String == "Lock" && we.Valid && we.String == "advisory" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("missing same-key advisory blocking evidence same=%v blocked=%v key=%v waitType=%+v wait=%+v err=%v", lastSame, lastBlocked, lastKey, lastWT, lastWE, lastErr)
}

func advisoryState(t *testing.T, ctx context.Context, o *pgx.Conn, id string) (string, bool, pgtype.Int4, int64) {
	t.Helper()
	var rid, state string
	var gen, epoch, audit int64
	var ledger bool
	var token pgtype.Int4
	if e := o.QueryRow(ctx, `SELECT request_id::text,journal_state,lease_generation,cluster_epoch,has_ledger,token_digest_length,audit_count FROM `+advisorySchema+`.read_state_v1($1::uuid)`, id).Scan(&rid, &state, &gen, &epoch, &ledger, &token, &audit); e != nil || rid != id || gen != 1 || epoch != 1 {
		t.Fatalf("read state rid=%s gen=%d epoch=%d err=%v", rid, gen, epoch, e)
	}
	return state, ledger, token, audit
}

func advisoryStale(t *testing.T, ctx context.Context, w, m, o *pgx.Conn, id string) {
	t.Helper()
	if _, e := o.Exec(ctx, `SELECT `+advisorySchema+`.reset_v1()`); e != nil {
		t.Fatal(e)
	}
	wt, e := w.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer wt.Rollback(context.Background())
	var wp int
	if e = wt.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&wp); e != nil {
		t.Fatal(e)
	}
	var key int64
	if e = wt.QueryRow(ctx, `SELECT `+advisorySchema+`.writer_insert_ledger_v1($1::uuid,'stale')`, id).Scan(&key); e != nil {
		t.Fatal(e)
	}
	mt, e := m.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer mt.Rollback(context.Background())
	var mp int
	if e = mt.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&mp); e != nil {
		t.Fatal(e)
	}
	bad := advisoryToken(id)
	bad[0] ^= 0xff
	c, cn := context.WithTimeout(ctx, time.Second)
	defer cn()
	var request, status string
	var state pgtype.Text
	if e = mt.QueryRow(c, `SELECT request_id::text,status,journal_state FROM `+advisorySchema+`.atomic_requeue_v1($1::uuid,1,$2,1)`, id, bad[:]).Scan(&request, &status, &state); e != nil || request != id || status != "LOST_FENCE" || state.Valid {
		t.Fatalf("stale %+v %s %v", state, status, e)
	}
	var advisoryLocks, ledgerLocks int
	if e = o.QueryRow(ctx, `SELECT count(*) FILTER(WHERE l.locktype='advisory'),count(*) FILTER(WHERE n.nspname=$2 AND c.relname='invocation_ledger_model') FROM pg_locks l LEFT JOIN pg_class c ON c.oid=l.relation LEFT JOIN pg_namespace n ON n.oid=c.relnamespace WHERE l.pid=$1`, mp, advisorySchema).Scan(&advisoryLocks, &ledgerLocks); e != nil || advisoryLocks != 0 || ledgerLocks != 0 {
		t.Fatalf("stale locks advisory=%d ledger=%d err=%v", advisoryLocks, ledgerLocks, e)
	}
	stateNow, ledger, token, audit := advisoryState(t, ctx, o, id)
	if stateNow != "RESOLVING" || ledger || !token.Valid || token.Int32 != 32 || audit != 0 {
		t.Fatalf("stale state=%s ledger=%v token=%+v audit=%d", stateNow, ledger, token, audit)
	}
	if e = mt.Rollback(ctx); e != nil {
		t.Fatal(e)
	}
	if e = wt.Rollback(ctx); e != nil {
		t.Fatal(e)
	}
	_ = key
	_ = wp
}
