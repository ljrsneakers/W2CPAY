// Package invoiceexpirypg implements the least-privilege PostgreSQL boundary
// for automatic expiry of elapsed, unfunded invoices.
package invoiceexpirypg

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/invoiceexpiry"
)

const (
	workerLogin                 = "w2cpay_worker_login"
	expiryAdvisoryLockNamespace = int32(0x57324345) // "W2CE"
	rollbackTimeout             = 2 * time.Second
)

const boundarySQL = `
SELECT current_setting('max_prepared_transactions')::integer,
       session_user::text,
       current_user::text,
       COALESCE((
         SELECT r.rolcanlogin AND r.rolinherit AND NOT r.rolsuper
           AND NOT r.rolcreatedb AND NOT r.rolcreaterole
           AND NOT r.rolreplication AND NOT r.rolbypassrls
           AND r.rolconnlimit = -1
           AND r.rolvaliduntil = 'infinity'::timestamptz
           AND r.rolconfig IS NOT DISTINCT FROM
             ARRAY['search_path=pg_catalog, payments, infra, merchant, audit']::text[]
           AND current_setting('search_path') =
             'pg_catalog, payments, infra, merchant, audit'
           AND EXISTS (
             SELECT 1 FROM pg_catalog.pg_roles capability
             WHERE capability.rolname = 'w2cpay_worker'
               AND NOT capability.rolcanlogin AND NOT capability.rolinherit
               AND NOT capability.rolsuper AND NOT capability.rolcreatedb
               AND NOT capability.rolcreaterole
               AND NOT capability.rolreplication
               AND NOT capability.rolbypassrls
               AND capability.rolconnlimit = -1
               AND capability.rolvaliduntil = 'infinity'::timestamptz
               AND capability.rolconfig IS NOT DISTINCT FROM
                 ARRAY['search_path=pg_catalog, payments, infra, merchant, audit']::text[]
           )
           AND EXISTS (
             SELECT 1
             FROM pg_catalog.pg_auth_members membership
             JOIN pg_catalog.pg_roles granted
               ON granted.oid = membership.roleid
             WHERE membership.member = r.oid
               AND granted.rolname = 'w2cpay_worker'
               AND NOT membership.admin_option
               AND membership.inherit_option
               AND NOT membership.set_option
           )
           AND NOT pg_has_role(session_user, 'w2cpay_table_owner', 'MEMBER')
           AND NOT pg_has_role(session_user, 'w2cpay_state_owner', 'MEMBER')
           AND has_function_privilege(
             session_user,
             'payments.expire_unfunded_invoice(uuid,bigint,text)',
             'EXECUTE'
           )
           AND has_table_privilege(
             session_user, 'payments.invoices', 'SELECT'
           )
           AND NOT has_table_privilege(
             session_user, 'payments.invoices', 'UPDATE'
           )
           AND NOT has_any_column_privilege(
             session_user, 'payments.invoices', 'UPDATE'
           )
           AND NOT has_schema_privilege(session_user, 'payments', 'CREATE')
         FROM pg_catalog.pg_roles r
         WHERE r.rolname = session_user
       ), false)
`

// Candidate time and eligibility are evaluated by PostgreSQL. Go supplies
// only the maximum batch size and never supplies an expiry cutoff.
const selectCandidatesSQL = `
SELECT invoice.id::text, invoice.invoice_version
FROM payments.invoices AS invoice
WHERE invoice.status = 'PENDING'
  AND invoice.expires_at <= statement_timestamp()
  AND invoice.received_amount_atomic = 0
  AND invoice.confirmed_amount_atomic = 0
ORDER BY invoice.expires_at, invoice.id
LIMIT $1::integer
`

const setStatementTimeoutSQL = `
SELECT pg_catalog.set_config('statement_timeout', $1::text, true)
`

const tryInvoiceLockSQL = `
SELECT pg_catalog.pg_try_advisory_xact_lock(
    $1::integer,
    pg_catalog.hashtext($2::text)
)
`

const expireInvoiceSQL = `
SELECT out_invoice_id::text,
       out_invoice_no::text,
       out_status::text,
       out_invoice_version
FROM payments.expire_unfunded_invoice(
    $1::uuid,
    $2::bigint,
    'invoice payment window elapsed'
)
`

type rowScanner interface {
	Scan(...any) error
}

type rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

type transaction interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) rowScanner
	Commit(context.Context) error
	Rollback(context.Context) error
}

type database interface {
	Query(context.Context, string, ...any) (rows, error)
	QueryRow(context.Context, string, ...any) rowScanner
	Begin(context.Context) (transaction, error)
}

type poolDatabase struct {
	pool *pgxpool.Pool
}

func (database poolDatabase) Query(
	ctx context.Context,
	query string,
	args ...any,
) (rows, error) {
	return database.pool.Query(ctx, query, args...)
}

func (database poolDatabase) QueryRow(
	ctx context.Context,
	query string,
	args ...any,
) rowScanner {
	return database.pool.QueryRow(ctx, query, args...)
}

func (database poolDatabase) Begin(ctx context.Context) (transaction, error) {
	tx, err := database.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return pgxTransaction{tx: tx}, nil
}

type pgxTransaction struct {
	tx pgx.Tx
}

func (tx pgxTransaction) Exec(
	ctx context.Context,
	query string,
	args ...any,
) (pgconn.CommandTag, error) {
	return tx.tx.Exec(ctx, query, args...)
}

func (tx pgxTransaction) QueryRow(
	ctx context.Context,
	query string,
	args ...any,
) rowScanner {
	return tx.tx.QueryRow(ctx, query, args...)
}

func (tx pgxTransaction) Commit(ctx context.Context) error {
	return tx.tx.Commit(ctx)
}

func (tx pgxTransaction) Rollback(ctx context.Context) error {
	return tx.tx.Rollback(ctx)
}

type candidate struct {
	id      string
	version int64
}

type candidateOutcome uint8

const (
	candidateExpired candidateOutcome = iota + 1
	candidateContended
	candidateSkipped
)

type Repository struct {
	database database
}

func New(pool *pgxpool.Pool) (*Repository, error) {
	if pool == nil {
		return nil, invoiceexpiry.ErrInvalidConfiguration
	}
	return newRepository(poolDatabase{pool: pool})
}

func newRepository(db database) (*Repository, error) {
	if nilish(db) {
		return nil, invoiceexpiry.ErrInvalidConfiguration
	}
	return &Repository{database: db}, nil
}

func (repository *Repository) CheckBoundary(ctx context.Context) error {
	if repository == nil || nilish(repository.database) || ctx == nil {
		return invoiceexpiry.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var preparedTransactions int32
	var sessionUser, currentUser string
	var strict bool
	if err := repository.database.QueryRow(ctx, boundarySQL).Scan(
		&preparedTransactions,
		&sessionUser,
		&currentUser,
		&strict,
	); err != nil {
		return databaseError(ctx, err)
	}
	if preparedTransactions != 0 || sessionUser != workerLogin ||
		currentUser != workerLogin || !strict {
		return invoiceexpiry.ErrInvalidContract
	}
	return nil
}

func (repository *Repository) ExpireEligible(
	ctx context.Context,
	limit int,
) (invoiceexpiry.BatchResult, error) {
	if repository == nil || nilish(repository.database) || ctx == nil ||
		limit < invoiceexpiry.MinBatchSize || limit > invoiceexpiry.MaxBatchSize {
		return invoiceexpiry.BatchResult{}, invoiceexpiry.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return invoiceexpiry.BatchResult{}, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return invoiceexpiry.BatchResult{}, invoiceexpiry.ErrInvalidContract
	}

	candidates, err := repository.selectCandidates(ctx, limit)
	if err != nil {
		return invoiceexpiry.BatchResult{}, err
	}
	result := invoiceexpiry.BatchResult{Examined: len(candidates)}
	for _, selected := range candidates {
		outcome, err := repository.expireCandidate(ctx, selected)
		if err != nil {
			return invoiceexpiry.BatchResult{}, err
		}
		switch outcome {
		case candidateExpired:
			result.Expired++
		case candidateContended:
			result.Contended++
		case candidateSkipped:
			result.Skipped++
		default:
			return invoiceexpiry.BatchResult{}, invoiceexpiry.ErrInvalidContract
		}
	}
	if !result.Valid(limit) {
		return invoiceexpiry.BatchResult{}, invoiceexpiry.ErrInvalidContract
	}
	return result, nil
}

func (repository *Repository) selectCandidates(
	ctx context.Context,
	limit int,
) ([]candidate, error) {
	resultRows, err := repository.database.Query(ctx, selectCandidatesSQL, limit)
	if err != nil {
		return nil, databaseError(ctx, err)
	}
	defer resultRows.Close()

	candidates := make([]candidate, 0, limit)
	for resultRows.Next() {
		var selected candidate
		if err := resultRows.Scan(&selected.id, &selected.version); err != nil {
			return nil, databaseError(ctx, err)
		}
		if selected.id == "" || selected.version < 0 || len(candidates) >= limit {
			return nil, invoiceexpiry.ErrInvalidContract
		}
		candidates = append(candidates, selected)
	}
	if err := resultRows.Err(); err != nil {
		return nil, databaseError(ctx, err)
	}
	return candidates, nil
}

func (repository *Repository) expireCandidate(
	ctx context.Context,
	selected candidate,
) (candidateOutcome, error) {
	statementTimeout, err := statementTimeoutFromContext(ctx)
	if err != nil {
		return 0, err
	}
	tx, err := repository.database.Begin(ctx)
	if err != nil {
		return 0, databaseError(ctx, err)
	}
	finished := false
	defer func() {
		if finished {
			return
		}
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.WithoutCancel(ctx),
			rollbackTimeout,
		)
		defer cleanupCancel()
		_ = tx.Rollback(cleanupCtx)
	}()

	if _, err := tx.Exec(ctx, setStatementTimeoutSQL, statementTimeout); err != nil {
		return 0, databaseError(ctx, err)
	}
	var acquired bool
	if err := tx.QueryRow(
		ctx,
		tryInvoiceLockSQL,
		expiryAdvisoryLockNamespace,
		selected.id,
	).Scan(&acquired); err != nil {
		return 0, databaseError(ctx, err)
	}
	if !acquired {
		if err := tx.Commit(ctx); err != nil {
			return 0, databaseError(ctx, err)
		}
		finished = true
		return candidateContended, nil
	}

	var invoiceID, invoiceNo, status string
	var version int64
	if err := tx.QueryRow(
		ctx,
		expireInvoiceSQL,
		selected.id,
		selected.version,
	).Scan(&invoiceID, &invoiceNo, &status, &version); err != nil {
		if expectedRace(ctx, err) {
			return candidateSkipped, nil
		}
		return 0, databaseError(ctx, err)
	}
	if invoiceID != selected.id || invoiceNo == "" || status != "EXPIRED" ||
		version != selected.version+1 {
		return 0, invoiceexpiry.ErrInvalidContract
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, databaseError(ctx, err)
	}
	finished = true
	return candidateExpired, nil
}

func statementTimeoutFromContext(ctx context.Context) (string, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return "", invoiceexpiry.ErrInvalidContract
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return "", context.DeadlineExceeded
	}
	milliseconds := (remaining + time.Millisecond - 1) / time.Millisecond
	if milliseconds < 1 {
		milliseconds = 1
	}
	return strconv.FormatInt(int64(milliseconds), 10) + "ms", nil
}

func expectedRace(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) {
		return false
	}
	// These codes are raised by the authoritative function when an invoice was
	// concurrently transitioned, funded, deleted, or had its version changed.
	// The failed transaction is rolled back and no Go-side state is inferred.
	switch postgresError.Code {
	case "23514", "40001", "P0002":
		return true
	default:
		return false
	}
}

func databaseError(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return invoiceexpiry.ErrInvalidContract
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		if strings.HasPrefix(postgresError.Code, "08") ||
			strings.HasPrefix(postgresError.Code, "53") ||
			postgresError.Code == "57P01" || postgresError.Code == "57P02" ||
			postgresError.Code == "57P03" {
			return fmt.Errorf("%w: %s", invoiceexpiry.ErrDatabaseUnavailable, postgresError.Code)
		}
		return fmt.Errorf("%w: SQLSTATE %s", invoiceexpiry.ErrInvalidContract, postgresError.Code)
	}
	return fmt.Errorf("%w: %v", invoiceexpiry.ErrDatabaseUnavailable, err)
}

func nilish(value any) bool {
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

var _ invoiceexpiry.Repository = (*Repository)(nil)
