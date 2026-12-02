package paymentreconcilerjournalpg

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"testing"
	"time"
)

const aclSchema = "m55_journal_acl_fixture"

type aclActor struct {
	name, cap, env string
	pool           *pgxpool.Pool
	allow          map[int]bool
}

func TestPostgres16JournalNonSuperuserACL(t *testing.T) {
	if os.Getenv("W2CPAY_RUN_M55_JOURNAL_ACL_INTEGRATION") != "1" {
		t.Skip("explicit ACL opt-in required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	actors := []aclActor{{"w2cpay_m55_acl_dispatcher_login", "w2cpay_m55_request_dispatcher__acl_fixture", "W2CPAY_TEST_M55_ACL_DISPATCHER_URL", nil, map[int]bool{0: true, 1: true, 2: true, 3: true, 4: true, 5: true, 6: true}}, {"w2cpay_m55_acl_reconciler_login", "w2cpay_m55_reconciler__acl_fixture", "W2CPAY_TEST_M55_ACL_RECONCILER_URL", nil, map[int]bool{7: true, 8: true}}, {"w2cpay_m55_acl_promoter_login", "w2cpay_m55_primary_promoter__acl_fixture", "W2CPAY_TEST_M55_ACL_PROMOTER_URL", nil, map[int]bool{9: true}}, {"w2cpay_m55_acl_outsider_login", "", "W2CPAY_TEST_M55_ACL_OUTSIDER_URL", nil, map[int]bool{}}}
	for i := range actors {
		dsn := os.Getenv(actors[i].env)
		if dsn == "" {
			t.Fatal("required role DSN missing")
		}
		actors[i].pool = aclPool(t, ctx, dsn, actors[i].name, actors[i].cap, "m55_acl_"+actors[i].name)
		defer actors[i].pool.Close()
	}
	assertACLIdentities(t, ctx, actors)
	calls := aclCalls()
	for i := range actors {
		for j, q := range calls {
			if actors[i].allow[j] {
				if _, e := actors[i].pool.Exec(ctx, q); e != nil {
					t.Fatalf("allow %s function %d: %s", actors[i].name, j, aclErr(e))
				}
			} else {
				_, err := actors[i].pool.Exec(ctx, q)
				var pe *pgconn.PgError
				if !errors.As(err, &pe) || pe.Code != "42501" {
					t.Fatalf("deny actor=%s function=%d want42501 got=%s", actors[i].name, j, aclErr(err))
				}
			}
		}
		aclStructural(t, ctx, &actors[i])
		aclDirtyReuse(t, ctx, &actors[i])
	}
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			if i == j {
				continue
			}
			probeCtx, probeCancel := context.WithTimeout(context.Background(), 3*time.Second)
			swap := aclPoolError(probeCtx, os.Getenv(actors[i].env), actors[j].name)
			probeCancel()
			if swap == nil {
				t.Fatal("valid-credential identity swap accepted")
			}
		}
	}
}

func aclPool(t *testing.T, ctx context.Context, dsn, want, capability, app string) *pgxpool.Pool {
	t.Helper()
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal("role DSN parse failed")
	}
	cfg.MaxConns = 1
	cfg.ConnConfig.RuntimeParams["application_name"] = app
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		var s, u, p, guc, db, application string
		var major, members, other int
		var recovery, readonly bool
		e := c.QueryRow(ctx, `SELECT session_user,current_user,current_setting('search_path'),current_setting('w2cpay.fixture_mode',true),current_database(),current_setting('application_name'),current_setting('server_version_num')::int/10000,pg_is_in_recovery(),current_setting('transaction_read_only')='on',(SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles x ON x.oid=m.member WHERE x.rolname=current_user AND ($1='' OR r.rolname=$1) AND NOT m.admin_option AND m.inherit_option AND NOT m.set_option),(SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles x ON x.oid=m.member WHERE x.rolname=current_user AND ($1='' OR r.rolname<>$1))`, capability).Scan(&s, &u, &p, &guc, &db, &application, &major, &recovery, &readonly, &members, &other)
		expected := 1
		if capability == "" {
			expected = 0
		}
		if e != nil || s != want || u != want || p != "pg_catalog" || guc != "role_acl" || db != "w2cpay_m55_journal_acl_fixture" || application != app || major != 16 || recovery || readonly || members != expected || other != 0 {
			return errors.New("startup identity boundary failed")
		}
		return nil
	}
	cfg.AfterRelease = func(c *pgx.Conn) bool {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if _, e := c.Exec(ctx, `DISCARD ALL`); e != nil {
			return false
		}
		if _, e := c.Exec(ctx, `SET search_path=pg_catalog`); e != nil {
			return false
		}
		if _, e := c.Exec(ctx, `SELECT set_config('application_name',$1,false)`, app); e != nil {
			return false
		}
		return true
	}
	p, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal("role pool create failed")
	}
	if e = p.Ping(ctx); e != nil {
		p.Close()
		t.Fatal("role pool startup probe failed")
	}
	return p
}
func aclPoolError(ctx context.Context, dsn, want string) error {
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		return e
	}
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		var s, u string
		if e := c.QueryRow(ctx, `SELECT session_user,current_user`).Scan(&s, &u); e != nil {
			return e
		}
		if s != want || u != want {
			return errors.New("identity mismatch")
		}
		return nil
	}
	p, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		return e
	}
	defer p.Close()
	return p.Ping(ctx)
}
func aclErr(e error) string {
	var p *pgconn.PgError
	if errors.As(e, &p) {
		return p.Code
	}
	return "redacted"
}
func acl42501(t *testing.T, ctx context.Context, p *pgxpool.Pool, q string) {
	t.Helper()
	_, e := p.Exec(ctx, q)
	var pe *pgconn.PgError
	if !errors.As(e, &pe) || pe.Code != "42501" {
		t.Fatalf("want 42501 got %s", aclErr(e))
	}
}

func aclCalls() []string {
	id := "'83000000-0000-7000-8000-000000000041'"
	tok := "decode(repeat('01',32),'hex')"
	return []string{"SELECT " + aclSchema + `.enqueue_paid_reconciliation_request_v2(` + id + `,10)`, "SELECT " + aclSchema + `.claim_paid_reconciliation_requests_v2(1,` + id + `,interval '1 second')`, "SELECT " + aclSchema + `.heartbeat_paid_reconciliation_request_v2(` + id + `,1,` + tok + `,1,interval '1 second')`, "SELECT " + aclSchema + `.mark_paid_reconciliation_resolving_v2(` + id + `,1,` + tok + `,1)`, "SELECT " + aclSchema + `.requeue_paid_reconciliation_request_v2(` + id + `,1,` + tok + `,1)`, "SELECT " + aclSchema + `.complete_paid_reconciliation_request_v2(` + id + `,1,` + tok + `,1)`, "SELECT " + aclSchema + `.terminalize_paid_reconciliation_request_v2(` + id + `,1,` + tok + `,1,'MAX_ATTEMPT_QUARANTINE')`, "SELECT " + aclSchema + `.process_paid_reconciliation_v2(` + id + `,10)`, "SELECT " + aclSchema + `.resolve_paid_reconciliation_v2(` + id + `)`, "SELECT " + aclSchema + `.advance_paid_reconciliation_primary_epoch_v2(1,'acl')`}
}

func assertACLIdentities(t *testing.T, ctx context.Context, a []aclActor) {
	t.Helper()
	seen := map[int]bool{}
	for i := range a {
		c, e := a[i].pool.Acquire(ctx)
		if e != nil {
			t.Fatal("acquire failed")
		}
		var s, u, p string
		var pid, limit int
		var super, cr, cd, br bool
		if e = c.QueryRow(ctx, `SELECT session_user,current_user,current_setting('search_path'),pg_backend_pid(),rolconnlimit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&s, &u, &p, &pid, &limit, &super, &cr, &cd, &br); e != nil {
			c.Release()
			t.Fatal("identity query failed")
		}
		if s != a[i].name || u != a[i].name || p != "pg_catalog" || limit != 5 || super || cr || cd || br || seen[pid] {
			c.Release()
			t.Fatal("identity/attribute boundary failed")
		}
		seen[pid] = true
		var n int
		if a[i].cap != "" {
			if e = c.QueryRow(ctx, `SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE u.rolname=current_user AND r.rolname=$1 AND NOT m.admin_option AND m.inherit_option AND NOT m.set_option`, a[i].cap).Scan(&n); e != nil || n != 1 {
				c.Release()
				t.Fatal("membership boundary failed")
			}
		} else {
			if e = c.QueryRow(ctx, `SELECT count(*) FROM pg_auth_members m JOIN pg_roles u ON u.oid=m.member WHERE u.rolname=current_user`).Scan(&n); e != nil || n != 0 {
				c.Release()
				t.Fatal("outsider membership")
			}
		}
		c.Release()
	}
}

func aclStructural(t *testing.T, ctx context.Context, a *aclActor) {
	t.Helper()
	roles := []string{"w2cpay_m55_request_dispatcher__acl_fixture", "w2cpay_m55_reconciler__acl_fixture", "w2cpay_m55_primary_promoter__acl_fixture", "w2cpay_m55_journal_owner__acl_fixture", "w2cpay_m55_payment_owner__acl_fixture", "w2cpay_m55_epoch_owner__acl_fixture"}
	for _, role := range roles {
		acl42501(t, ctx, a.pool, "SET ROLE "+role)
	}
	for _, q := range []string{"SET SESSION AUTHORIZATION postgres", "GRANT w2cpay_m55_reconciler__acl_fixture TO " + a.name, "ALTER ROLE " + a.name + " SUPERUSER", "CREATE TABLE " + aclSchema + ".forbidden(id int)", "CREATE TABLE public.forbidden(id int)"} {
		acl42501(t, ctx, a.pool, q)
	}
	tables := []struct{ name, selectCol, insert, update string }{{"journal_model", "id", "('83000000-0000-7000-8000-000000000091','X')", "state='X'"}, {"invocation_ledger_model", "id", "('83000000-0000-7000-8000-000000000092',decode('00','hex'))", "result_digest=decode('00','hex')"}, {"primary_epoch_model", "epoch", "(false,2)", "epoch=2"}, {"audit_model", "event", "('X')", "event='X'"}}
	for _, x := range tables {
		n := aclSchema + "." + x.name
		insertSQL := "INSERT INTO " + n + " VALUES" + x.insert
		if x.name == "audit_model" {
			insertSQL = "INSERT INTO " + n + "(event) VALUES('X')"
		}
		for qi, q := range []string{"SELECT * FROM " + n, "SELECT " + x.selectCol + " FROM " + n, insertSQL, "UPDATE " + n + " SET " + x.update, "DELETE FROM " + n, "TRUNCATE " + n, "GRANT REFERENCES ON " + n + " TO " + a.name, "GRANT TRIGGER ON " + n + " TO " + a.name, "COPY " + n + " TO STDOUT"} {
			_, err := a.pool.Exec(ctx, q)
			var pe *pgconn.PgError
			if !errors.As(err, &pe) || pe.Code != "42501" {
				t.Fatalf("struct actor=%s table=%s op=%d got=%s", a.name, x.name, qi, aclErr(err))
			}
		}
		tx, e := a.pool.Begin(ctx)
		if e != nil {
			t.Fatal("lock tx")
		}
		_, e = tx.Exec(ctx, "LOCK TABLE "+n+" IN ACCESS EXCLUSIVE MODE")
		var pe *pgconn.PgError
		if !errors.As(e, &pe) || pe.Code != "42501" {
			tx.Rollback(ctx)
			t.Fatalf("LOCK want 42501 got %s", aclErr(e))
		}
		_ = tx.Rollback(ctx)
	}
	for _, q := range []string{"SELECT nextval('" + aclSchema + ".audit_model_id_seq')", "SELECT setval('" + aclSchema + ".audit_model_id_seq',1)", "SELECT * FROM " + aclSchema + ".audit_model_id_seq"} {
		acl42501(t, ctx, a.pool, q)
	}
}

func aclDirtyReuse(t *testing.T, ctx context.Context, a *aclActor) {
	t.Helper()
	c, e := a.pool.Acquire(ctx)
	if e != nil {
		t.Fatal("dirty acquire")
	}
	var dirtyPID int
	_ = c.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&dirtyPID)
	_, e = c.Exec(ctx, `SET search_path=public;SET application_name='dirty';SET work_mem='1MB';PREPARE acl_dirty AS SELECT 1;CREATE TEMP TABLE acl_dirty_temp(id int)`)
	if e != nil {
		c.Release()
		t.Fatal("dirty setup")
	}
	c.Release()
	c, e = a.pool.Acquire(ctx)
	if e != nil {
		t.Fatal("clean reacquire")
	}
	defer c.Release()
	var path, app, work string
	var prepared, cleanPID int
	var temp pgtype.Text
	if e = c.QueryRow(ctx, `SELECT current_setting('search_path'),current_setting('application_name'),current_setting('work_mem'),pg_backend_pid(),(SELECT count(*) FROM pg_prepared_statements WHERE name='acl_dirty'),to_regclass('pg_temp.acl_dirty_temp')::text`).Scan(&path, &app, &work, &cleanPID, &prepared, &temp); e != nil || path != "pg_catalog" || app != "m55_acl_"+a.name || work == "1MB" || prepared != 0 || temp.Valid || dirtyPID <= 0 || cleanPID <= 0 {
		t.Fatal("pool reuse cleanup failed")
	}
}
