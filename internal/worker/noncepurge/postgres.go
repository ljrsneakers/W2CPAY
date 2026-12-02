// Package noncepurge runs bounded, worker-only cleanup of expired runtime
// evidence. PostgreSQL remains the authority; this package only removes rows
// whose database-owned retention window has elapsed.
package noncepurge

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	MinBatchSize = 1
	MaxBatchSize = 10000

	// The two-key advisory-lock namespace retains the original "W2CP" / "NONC"
	// values for rolling-deployment compatibility. It now serializes all
	// runtime-evidence maintenance performed by this package. Transaction scope
	// guarantees release on success, failure, timeout, or cancellation.
	advisoryLockNamespace int32 = 0x57324350
	advisoryLockResource  int32 = 0x4e4f4e43

	rollbackTimeout = 2 * time.Second
)

const (
	setStatementTimeoutQuery = `
SELECT pg_catalog.set_config('statement_timeout', $1::text, true)
`
	tryAdvisoryLockQuery = `
SELECT pg_catalog.pg_try_advisory_xact_lock(
    $1::integer,
    $2::integer
)
`
	purgeAPINoncesQuery = `
SELECT auth.purge_expired_api_nonces($1::integer)
`
	purgeQuoteCandidatesQuery = `
SELECT pricing.purge_expired_payment_intent_quote_candidates_v1($1::integer)
`
)

type transaction interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) pgx.Row
	Commit(context.Context) error
	Rollback(context.Context) error
}

type beginTransaction func(context.Context) (transaction, error)

// Result distinguishes a passive replica from the Worker that acquired the
// transaction-scoped maintenance lock.
type Result struct {
	Acquired               bool
	APINoncesDeleted       int
	QuoteCandidatesDeleted int
}

// Purger removes at most the requested number of rows from each expired
// runtime-evidence class.
type Purger interface {
	Purge(context.Context, int) (Result, error)
}

// PostgresPurger calls the worker-only SECURITY DEFINER function while holding
// a cluster-wide transaction-scoped advisory lock.
type PostgresPurger struct {
	begin beginTransaction
}

func NewPostgresPurger(pool *pgxpool.Pool) (*PostgresPurger, error) {
	if pool == nil {
		return nil, errors.New(
			"runtime evidence maintenance database pool is required",
		)
	}
	return newPostgresPurger(func(ctx context.Context) (transaction, error) {
		return pool.Begin(ctx)
	})
}

func newPostgresPurger(begin beginTransaction) (*PostgresPurger, error) {
	if begin == nil {
		return nil, errors.New(
			"runtime evidence maintenance transaction starter is required",
		)
	}
	return &PostgresPurger{begin: begin}, nil
}

func (purger *PostgresPurger) Purge(
	ctx context.Context,
	batchSize int,
) (Result, error) {
	if purger == nil || purger.begin == nil {
		return Result{}, errors.New(
			"runtime evidence maintenance repository is not initialized",
		)
	}
	if ctx == nil {
		return Result{}, errors.New(
			"runtime evidence maintenance context is required",
		)
	}
	if batchSize < MinBatchSize || batchSize > MaxBatchSize {
		return Result{}, fmt.Errorf(
			"%w: "+
				"runtime evidence maintenance batch size must be between %d and %d",
			ErrContractViolation,
			MinBatchSize,
			MaxBatchSize,
		)
	}

	statementTimeout, err := statementTimeoutFromContext(ctx)
	if err != nil {
		return Result{}, err
	}
	tx, err := purger.begin(ctx)
	if err != nil {
		return Result{}, fmt.Errorf(
			"begin runtime evidence maintenance transaction: %w",
			err,
		)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		cleanupCtx, cleanupCancel := context.WithTimeout(
			context.WithoutCancel(ctx),
			rollbackTimeout,
		)
		defer cleanupCancel()
		_ = tx.Rollback(cleanupCtx)
	}()

	if _, err := tx.Exec(
		ctx,
		setStatementTimeoutQuery,
		statementTimeout,
	); err != nil {
		return Result{}, fmt.Errorf(
			"set runtime evidence maintenance statement timeout: %w",
			err,
		)
	}

	var acquired bool
	if err := tx.QueryRow(
		ctx,
		tryAdvisoryLockQuery,
		advisoryLockNamespace,
		advisoryLockResource,
	).Scan(&acquired); err != nil {
		return Result{}, fmt.Errorf(
			"acquire runtime evidence maintenance advisory lock: %w",
			err,
		)
	}

	if !acquired {
		if err := tx.Commit(ctx); err != nil {
			return Result{}, fmt.Errorf(
				"commit passive runtime evidence maintenance transaction: %w",
				err,
			)
		}
		committed = true
		return Result{Acquired: false}, nil
	}

	apiNoncesDeleted, err := executeBoundedPurge(
		ctx,
		tx,
		purgeAPINoncesQuery,
		batchSize,
		"API nonce",
	)
	if err != nil {
		return Result{}, err
	}
	quoteCandidatesDeleted, err := executeBoundedPurge(
		ctx,
		tx,
		purgeQuoteCandidatesQuery,
		batchSize,
		"payment-intent quote candidate",
	)
	if err != nil {
		return Result{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Result{}, fmt.Errorf(
			"commit runtime evidence maintenance transaction: %w",
			err,
		)
	}
	committed = true

	return Result{
		Acquired:               true,
		APINoncesDeleted:       apiNoncesDeleted,
		QuoteCandidatesDeleted: quoteCandidatesDeleted,
	}, nil
}

func executeBoundedPurge(
	ctx context.Context,
	tx transaction,
	query string,
	batchSize int,
	evidenceName string,
) (int, error) {
	var deleted int32
	if err := tx.QueryRow(ctx, query, batchSize).Scan(&deleted); err != nil {
		return 0, fmt.Errorf(
			"execute bounded %s purge: %w",
			evidenceName,
			err,
		)
	}
	if deleted < 0 || int(deleted) > batchSize {
		return 0, newContractError(fmt.Sprintf(
			"database returned an invalid %s purge deletion count",
			evidenceName,
		))
	}
	return int(deleted), nil
}

func statementTimeoutFromContext(ctx context.Context) (string, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return "", newContractError(
			"runtime evidence maintenance context must carry a deadline",
		)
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

func isNilDependency(value any) bool {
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
