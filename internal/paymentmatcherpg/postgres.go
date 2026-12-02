// Package paymentmatcherpg provides the least-privilege PostgreSQL boundary
// for the payment matcher scheduler.
package paymentmatcherpg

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

	"github.com/w2cpay/w2c-crypto-pay/internal/paymentmatcher"
)

// These statements deliberately contain no business input and no table DML.
// The database functions own finality evaluation, exact matching, locking,
// idempotency, state transitions and audit evidence. The sole Go-supplied
// argument is a bounded work limit.
const processFinalitySQL = `
SELECT *
FROM chain.process_pending_finality_for_matcher_v1($1::integer)`

const processMatchesSQL = `
SELECT *
FROM payments.process_finalized_tron_exact_matches_v1($1::integer)`

// V1 disables two-phase commit because prepared transactions may survive
// credential revocation. The identity assertions also catch a pooled
// connection crossing a SET ROLE boundary.
const boundarySQL = `
SELECT
    current_setting('max_prepared_transactions')::integer,
    session_user::text,
    current_user::text,
    pg_has_role(
        session_user,
        'w2cpay_matcher',
        'MEMBER'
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

// Repository implements paymentmatcher.Repository without exposing raw
// payment or transaction data to the Go runtime.
type Repository struct {
	queryer queryer
}

func NewRepository(pool *pgxpool.Pool) (*Repository, error) {
	if pool == nil {
		return nil, paymentmatcher.ErrInvalidConfiguration
	}
	return newRepository(poolQueryer{pool: pool})
}

func newRepository(queryer queryer) (*Repository, error) {
	if isNil(queryer) {
		return nil, paymentmatcher.ErrInvalidConfiguration
	}
	return &Repository{queryer: queryer}, nil
}

func (repository *Repository) CheckBoundary(ctx context.Context) error {
	if repository == nil ||
		isNil(repository.queryer) ||
		ctx == nil {
		return paymentmatcher.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	var maxPreparedTransactions int32
	var sessionUser string
	var currentUser string
	var capabilityMember bool
	if err := repository.queryer.QueryRow(
		ctx,
		boundarySQL,
	).Scan(
		&maxPreparedTransactions,
		&sessionUser,
		&currentUser,
		&capabilityMember,
	); err != nil {
		return databaseError(ctx, "check matcher boundary", err)
	}
	if maxPreparedTransactions != 0 ||
		sessionUser == "" ||
		sessionUser != currentUser ||
		!capabilityMember {
		return paymentmatcher.ErrInvalidContract
	}
	return nil
}

func (repository *Repository) ProcessFinality(
	ctx context.Context,
	limit int,
) (paymentmatcher.FinalityResult, error) {
	if repository == nil ||
		isNil(repository.queryer) ||
		ctx == nil ||
		!validLimit(limit) {
		return paymentmatcher.FinalityResult{},
			paymentmatcher.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return paymentmatcher.FinalityResult{}, err
	}

	var evaluated int64
	var satisfied int64
	var pending int64
	var conflict int64
	if err := repository.queryer.QueryRow(
		ctx,
		processFinalitySQL,
		limit,
	).Scan(
		&evaluated,
		&satisfied,
		&pending,
		&conflict,
	); err != nil {
		return paymentmatcher.FinalityResult{},
			databaseError(ctx, "process matcher finality", err)
	}
	if !validFinalityCounters(
		limit,
		evaluated,
		satisfied,
		pending,
		conflict,
	) {
		return paymentmatcher.FinalityResult{},
			paymentmatcher.ErrInvalidContract
	}
	return paymentmatcher.FinalityResult{
		Evaluated: int(evaluated),
		Satisfied: int(satisfied),
		Pending:   int(pending),
		Conflict:  int(conflict),
	}, nil
}

func (repository *Repository) ProcessMatches(
	ctx context.Context,
	limit int,
) (paymentmatcher.MatchResult, error) {
	if repository == nil ||
		isNil(repository.queryer) ||
		ctx == nil ||
		!validLimit(limit) {
		return paymentmatcher.MatchResult{},
			paymentmatcher.ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return paymentmatcher.MatchResult{}, err
	}

	var scanned int64
	var matched int64
	var skipped int64
	if err := repository.queryer.QueryRow(
		ctx,
		processMatchesSQL,
		limit,
	).Scan(
		&scanned,
		&matched,
		&skipped,
	); err != nil {
		return paymentmatcher.MatchResult{},
			databaseError(ctx, "process matcher matches", err)
	}
	if !validMatchCounters(limit, scanned, matched, skipped) {
		return paymentmatcher.MatchResult{},
			paymentmatcher.ErrInvalidContract
	}
	return paymentmatcher.MatchResult{
		Scanned: int(scanned), Matched: int(matched), Skipped: int(skipped),
	}, nil
}

func validLimit(limit int) bool {
	return limit >= paymentmatcher.MinBatchSize &&
		limit <= paymentmatcher.MaxBatchSize
}

func validFinalityCounters(
	limit int,
	evaluated int64,
	satisfied int64,
	pending int64,
	conflict int64,
) bool {
	return validLimit(limit) &&
		evaluated >= 0 &&
		evaluated <= int64(limit) &&
		satisfied >= 0 &&
		pending >= 0 &&
		conflict >= 0 &&
		satisfied <= evaluated &&
		pending <= evaluated &&
		conflict <= evaluated &&
		satisfied+pending+conflict == evaluated
}

func validMatchCounters(
	limit int,
	scanned int64,
	matched int64,
	skipped int64,
) bool {
	return validLimit(limit) &&
		scanned >= 0 &&
		scanned <= int64(limit) &&
		matched >= 0 && skipped >= 0 &&
		matched <= scanned && skipped <= scanned &&
		matched+skipped == scanned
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
			paymentmatcher.ErrInvalidContract,
			operation,
		)
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		if transientSQLState(postgresError.Code) {
			return fmt.Errorf(
				"%w: %s",
				paymentmatcher.ErrDatabaseUnavailable,
				operation,
			)
		}
		// Matcher SQLSTATEs are fail-closed. Constraint violations, guard
		// raises, missing capabilities and unknown server-side failures may
		// represent a ledger invariant breach; retrying them indefinitely
		// would hide that breach.
		return fmt.Errorf(
			"%w: %s",
			paymentmatcher.ErrInvalidContract,
			operation,
		)
	}
	// A non-PostgreSQL error is retryable only when the driver can identify a
	// transport failure. Unknown Scan/protocol/type errors can indicate schema
	// or result-contract drift and must stop the Matcher instead of being
	// hidden by an infinite availability retry loop.
	var networkError net.Error
	if pgconn.SafeToRetry(err) ||
		pgconn.Timeout(err) ||
		errors.As(err, &networkError) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		// Do not retain driver text: it can contain endpoint or credential
		// data.
		return fmt.Errorf(
			"%w: %s",
			paymentmatcher.ErrDatabaseUnavailable,
			operation,
		)
	}
	return fmt.Errorf(
		"%w: %s",
		paymentmatcher.ErrInvalidContract,
		operation,
	)
}

func transientSQLState(code string) bool {
	switch code {
	case "40001", // serialization_failure
		"40P01", // deadlock_detected
		"57014", // query_canceled (for example statement_timeout)
		"57P01", // admin_shutdown
		"57P02", // crash_shutdown
		"57P03", // cannot_connect_now
		"58030": // io_error
		return true
	default:
		return strings.HasPrefix(code, "08") || // connection_exception
			strings.HasPrefix(code, "53") // insufficient_resources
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
