// Package paymentreconcilerpg provides the fail-closed PostgreSQL boundary for
// the V29 payment reconciliation scheduler.
package paymentreconcilerpg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/paymentreconciler"
)

// The aggregate batch function owns every candidate identity, evidence,
// locking, transition, history, and outbox decision. Go supplies only a bounded
// row limit and receives non-sensitive counters.
const processReconciliationSQL = `
SELECT *
FROM payments.process_paid_reconciliation_v1($1::integer)`

const reconcilerLoginRole = "w2cpay_reconciler_login"

// This preflight rejects a drifted login, capability, search path, or role
// membership graph before the scheduler can invoke the aggregate function.
const boundarySQL = `
SELECT
    current_setting('max_prepared_transactions')::integer,
    session_user::text,
    current_user::text,
    COALESCE(
        (
            SELECT
                login_role.rolname = 'w2cpay_reconciler_login'
                AND login_role.rolcanlogin
                AND login_role.rolinherit
                AND NOT login_role.rolsuper
                AND NOT login_role.rolcreatedb
                AND NOT login_role.rolcreaterole
                AND NOT login_role.rolreplication
                AND NOT login_role.rolbypassrls
                AND login_role.rolconnlimit = -1
                AND login_role.rolvaliduntil = 'infinity'::timestamptz
                AND login_role.rolconfig IS NOT DISTINCT FROM
                    ARRAY['search_path=pg_catalog, payments']::text[]
                AND session_user = 'w2cpay_reconciler_login'
                AND current_user = session_user
                AND current_setting('search_path') =
                    'pg_catalog, payments'
                AND EXISTS (
                    SELECT 1
                    FROM pg_catalog.pg_roles AS capability_role
                    WHERE capability_role.rolname = 'w2cpay_reconciler'
                      AND NOT capability_role.rolcanlogin
                      AND NOT capability_role.rolinherit
                      AND NOT capability_role.rolsuper
                      AND NOT capability_role.rolcreatedb
                      AND NOT capability_role.rolcreaterole
                      AND NOT capability_role.rolreplication
                      AND NOT capability_role.rolbypassrls
                      AND capability_role.rolconnlimit = -1
                      AND capability_role.rolvaliduntil =
                          'infinity'::timestamptz
                      AND capability_role.rolconfig IS NOT DISTINCT FROM
                          ARRAY[
                              'search_path=pg_catalog, payments'
                          ]::text[]
                )
                AND EXISTS (
                    SELECT 1
                    FROM pg_catalog.pg_auth_members AS membership
                    JOIN pg_catalog.pg_roles AS granted_role
                      ON granted_role.oid = membership.roleid
                    WHERE membership.member = login_role.oid
                      AND granted_role.rolname = 'w2cpay_reconciler'
                      AND NOT membership.admin_option
                      AND membership.inherit_option
                      AND NOT membership.set_option
                )
                AND NOT EXISTS (
                    SELECT 1
                    FROM pg_catalog.pg_auth_members AS membership
                    JOIN pg_catalog.pg_roles AS granted_role
                      ON granted_role.oid = membership.roleid
                    JOIN pg_catalog.pg_roles AS member_role
                      ON member_role.oid = membership.member
                    JOIN pg_catalog.pg_roles AS grantor_role
                      ON grantor_role.oid = membership.grantor
                    WHERE (
                        granted_role.rolname IN (
                            'w2cpay_reconciler_login',
                            'w2cpay_reconciler'
                        )
                        OR member_role.rolname IN (
                            'w2cpay_reconciler_login',
                            'w2cpay_reconciler'
                        )
                        OR grantor_role.rolname IN (
                            'w2cpay_reconciler_login',
                            'w2cpay_reconciler'
                        )
                    )
                      AND NOT (
                          member_role.rolname =
                              'w2cpay_reconciler_login'
                          AND granted_role.rolname =
                              'w2cpay_reconciler'
                          AND NOT membership.admin_option
                          AND membership.inherit_option
                          AND NOT membership.set_option
                      )
                )
            FROM pg_catalog.pg_roles AS login_role
            WHERE login_role.rolname = session_user
        ),
        false
    )`

type rowScanner interface {
	Scan(...any) error
}

type queryer interface {
	QueryRow(context.Context, string, ...any) rowScanner
}

type poolQueryer struct {
	pool *pgxpool.Pool
}

func (queryer poolQueryer) QueryRow(
	ctx context.Context,
	query string,
	arguments ...any,
) rowScanner {
	return queryer.pool.QueryRow(ctx, query, arguments...)
}

// Repository exposes only the identity preflight and the one aggregate V29
// reconciliation function.
type Repository struct {
	queryer queryer
}

func NewRepository(pool *pgxpool.Pool) (*Repository, error) {
	if pool == nil {
		return nil, paymentreconciler.ErrInvalidConfiguration
	}
	return newRepository(poolQueryer{pool: pool})
}

func newRepository(queryer queryer) (*Repository, error) {
	if isNil(queryer) {
		return nil, paymentreconciler.ErrInvalidConfiguration
	}
	return &Repository{queryer: queryer}, nil
}

func (repository *Repository) CheckBoundary(ctx context.Context) error {
	if repository == nil ||
		isNil(repository.queryer) ||
		ctx == nil {
		return paymentreconciler.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	var maxPreparedTransactions int32
	var sessionUser string
	var currentUser string
	var strictIdentity bool
	if err := repository.queryer.QueryRow(
		ctx,
		boundarySQL,
	).Scan(
		&maxPreparedTransactions,
		&sessionUser,
		&currentUser,
		&strictIdentity,
	); err != nil {
		return databaseError(ctx, "check reconciler boundary", err)
	}
	if maxPreparedTransactions != 0 ||
		sessionUser != reconcilerLoginRole ||
		currentUser != reconcilerLoginRole ||
		!strictIdentity {
		return paymentreconciler.ErrInvalidContract
	}
	return nil
}

func (repository *Repository) Reconcile(
	ctx context.Context,
	limit int,
) (paymentreconciler.BatchResult, error) {
	if repository == nil ||
		isNil(repository.queryer) ||
		ctx == nil ||
		limit < paymentreconciler.MinBatchSize ||
		limit > paymentreconciler.MaxBatchSize {
		return paymentreconciler.BatchResult{},
			paymentreconciler.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return paymentreconciler.BatchResult{}, err
	}

	var examined int64
	var escalated int64
	var appended int64
	var skipped int64
	if err := repository.queryer.QueryRow(
		ctx,
		processReconciliationSQL,
		limit,
	).Scan(
		&examined,
		&escalated,
		&appended,
		&skipped,
	); err != nil {
		return paymentreconciler.BatchResult{},
			databaseError(ctx, "process paid reconciliation", err)
	}
	if !validBatchCounters(
		limit,
		examined,
		escalated,
		appended,
		skipped,
	) {
		return paymentreconciler.BatchResult{},
			paymentreconciler.ErrInvalidContract
	}
	return paymentreconciler.BatchResult{
		Examined:  int(examined),
		Escalated: int(escalated),
		Appended:  int(appended),
		Skipped:   int(skipped),
	}, nil
}

func validBatchCounters(
	limit int,
	examined int64,
	escalated int64,
	appended int64,
	skipped int64,
) bool {
	return limit >= paymentreconciler.MinBatchSize &&
		limit <= paymentreconciler.MaxBatchSize &&
		examined >= 0 &&
		examined <= int64(limit) &&
		escalated >= 0 &&
		appended >= 0 &&
		skipped >= 0 &&
		escalated <= examined &&
		appended <= examined &&
		skipped <= examined &&
		escalated+appended+skipped == examined
}

func databaseError(
	ctx context.Context,
	operation string,
	err error,
) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf(
			"%w: %s returned no row",
			paymentreconciler.ErrInvalidContract,
			operation,
		)
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		if transientSQLState(postgresError.Code) {
			return fmt.Errorf(
				"%w: %s",
				paymentreconciler.ErrDatabaseUnavailable,
				operation,
			)
		}
		return fmt.Errorf(
			"%w: %s",
			paymentreconciler.ErrInvalidContract,
			operation,
		)
	}
	var networkError net.Error
	if pgconn.SafeToRetry(err) ||
		pgconn.Timeout(err) ||
		errors.As(err, &networkError) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf(
			"%w: %s",
			paymentreconciler.ErrDatabaseUnavailable,
			operation,
		)
	}
	return fmt.Errorf(
		"%w: %s",
		paymentreconciler.ErrInvalidContract,
		operation,
	)
}

func transientSQLState(code string) bool {
	switch code {
	case "40001",
		"40P01",
		"57014",
		"57P01",
		"57P02",
		"57P03",
		"58030":
		return true
	default:
		return strings.HasPrefix(code, "08") ||
			strings.HasPrefix(code, "53")
	}
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
