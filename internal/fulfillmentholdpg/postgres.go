// Package fulfillmentholdpg provides the EXECUTE-only Worker boundary for
// stale fulfillment-hold escalation.
package fulfillmentholdpg

import (
	"context"
	"errors"
	"reflect"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/fulfillmenthold"
)

const processSQL = `SELECT * FROM fulfillment.process_hold_timeouts_v1($1::integer)`
const workerLogin = "w2cpay_worker_login"
const boundarySQL = `
SELECT current_setting('max_prepared_transactions')::integer,
       session_user::text, current_user::text,
       COALESCE((SELECT r.rolcanlogin AND r.rolinherit AND NOT r.rolsuper
          AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication
          AND NOT r.rolbypassrls AND r.rolconnlimit = -1
          AND r.rolvaliduntil = 'infinity'::timestamptz
          AND r.rolconfig IS NOT DISTINCT FROM
              ARRAY['search_path=pg_catalog, payments, infra, merchant, audit']::text[]
          AND current_setting('search_path') =
              'pg_catalog, payments, infra, merchant, audit'
          AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles c
             WHERE c.rolname='w2cpay_worker' AND NOT c.rolcanlogin
               AND NOT c.rolinherit AND NOT c.rolsuper AND NOT c.rolcreatedb
               AND NOT c.rolcreaterole AND NOT c.rolreplication
               AND NOT c.rolbypassrls AND c.rolconnlimit=-1
               AND c.rolvaliduntil='infinity'::timestamptz
               AND c.rolconfig IS NOT DISTINCT FROM
                 ARRAY['search_path=pg_catalog, payments, infra, merchant, audit']::text[])
          AND EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
             JOIN pg_catalog.pg_roles g ON g.oid=m.roleid
             WHERE m.member=r.oid AND g.rolname='w2cpay_worker'
               AND NOT m.admin_option AND m.inherit_option AND NOT m.set_option)
          AND NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_auth_members m
            JOIN pg_catalog.pg_roles granted ON granted.oid=m.roleid
            JOIN pg_catalog.pg_roles member_role ON member_role.oid=m.member
            JOIN pg_catalog.pg_roles grantor_role ON grantor_role.oid=m.grantor
            WHERE (granted.rolname IN ('w2cpay_worker_login','w2cpay_worker')
                OR member_role.rolname IN ('w2cpay_worker_login','w2cpay_worker')
                OR grantor_role.rolname IN ('w2cpay_worker_login','w2cpay_worker'))
              AND NOT (member_role.rolname='w2cpay_worker_login'
                AND granted.rolname='w2cpay_worker'
                AND NOT m.admin_option AND m.inherit_option AND NOT m.set_option))
          AND NOT pg_has_role(session_user, 'w2cpay_table_owner', 'MEMBER')
          AND NOT has_schema_privilege(session_user, 'fulfillment', 'CREATE')
          FROM pg_catalog.pg_roles r WHERE r.rolname=session_user), false)`

type rowScanner interface{ Scan(...any) error }
type queryer interface {
	QueryRow(context.Context, string, ...any) rowScanner
}
type poolQueryer struct{ pool *pgxpool.Pool }

func (q poolQueryer) QueryRow(ctx context.Context, s string, a ...any) rowScanner {
	return q.pool.QueryRow(ctx, s, a...)
}

type Repository struct{ queryer queryer }

func New(pool *pgxpool.Pool) (*Repository, error) {
	if pool == nil {
		return nil, fulfillmenthold.ErrInvalidConfiguration
	}
	return newRepository(poolQueryer{pool})
}
func newRepository(q queryer) (*Repository, error) {
	if isNil(q) {
		return nil, fulfillmenthold.ErrInvalidConfiguration
	}
	return &Repository{q}, nil
}
func (r *Repository) CheckBoundary(ctx context.Context) error {
	if r == nil || isNil(r.queryer) || ctx == nil {
		return fulfillmenthold.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var prepared int32
	var session, current string
	var strict bool
	if err := r.queryer.QueryRow(ctx, boundarySQL).Scan(&prepared, &session, &current, &strict); err != nil {
		return dbError(ctx, err)
	}
	if prepared != 0 || session != workerLogin || current != workerLogin || !strict {
		return fulfillmenthold.ErrInvalidContract
	}
	return nil
}
func (r *Repository) Escalate(ctx context.Context, limit int) (fulfillmenthold.BatchResult, error) {
	if r == nil || isNil(r.queryer) || ctx == nil || limit < fulfillmenthold.MinBatchSize || limit > fulfillmenthold.MaxBatchSize {
		return fulfillmenthold.BatchResult{}, fulfillmenthold.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return fulfillmenthold.BatchResult{}, err
	}
	var e, x, a, s int64
	if err := r.queryer.QueryRow(ctx, processSQL, limit).Scan(&e, &x, &a, &s); err != nil {
		return fulfillmenthold.BatchResult{}, dbError(ctx, err)
	}
	if e < 0 || e > int64(limit) || x < 0 || a < 0 || s < 0 || x > e || a != x || s > e || x+s != e {
		return fulfillmenthold.BatchResult{}, fulfillmenthold.ErrInvalidContract
	}
	return fulfillmenthold.BatchResult{Examined: int(e), Escalated: int(x), Alerted: int(a), Skipped: int(s)}, nil
}
func dbError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return fulfillmenthold.ErrInvalidContract
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		if strings.HasPrefix(pe.Code, "08") || pe.Code == "57P01" || pe.Code == "57P02" || pe.Code == "57P03" {
			return fulfillmenthold.ErrDatabaseUnavailable
		}
		return fulfillmenthold.ErrInvalidContract
	}
	return fulfillmenthold.ErrDatabaseUnavailable
}
func isNil(v any) bool {
	if v == nil {
		return true
	}
	x := reflect.ValueOf(v)
	switch x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return x.IsNil()
	}
	return false
}

var _ fulfillmenthold.Repository = (*Repository)(nil)
