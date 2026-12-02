package invoicecancel

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// resolveInvoiceSQL binds the public invoice_no -> (id, merchant_id)
	// resolution to the actor's live invoice.cancel scope, on the READ-ONLY
	// pool. $1 is the platform flag (which short-circuits the merchant filter),
	// $2 the authorized merchant set, $3 the invoice_no. A missing row — whether
	// the invoice is unknown or merely outside scope — is indistinguishable to
	// the caller, so cancel can never be used to enumerate foreign invoices.
	// w2cpay_readonly retains the payments.invoices column SELECT that migration
	// 000022 revoked from w2cpay_api.
	resolveInvoiceSQL = `
		SELECT invoice.id::text, invoice.merchant_id::text
		FROM payments.invoices AS invoice
		WHERE invoice.invoice_no = $3::text
		  AND ($1::boolean OR invoice.merchant_id = ANY(($2::text[])::uuid[]))`

	// cancelInvoiceSQL calls the already-EXECUTE-granted SECURITY DEFINER
	// function on the APP pool (w2cpay_api). Its four output columns are the only
	// money facts this boundary trusts; the function's own FOR UPDATE re-read,
	// version CAS and PENDING re-check are the authoritative fence.
	cancelInvoiceSQL = `
		SELECT out_invoice_id::text, out_invoice_no, out_status, out_invoice_version
		FROM payments.cancel_unfunded_invoice($1::uuid, $2::bigint, $3::uuid, $4::text)`
)

// row is the minimal single-row scan surface the concrete repository needs;
// pgx.Row satisfies it, and tests substitute a stub.
type row interface {
	Scan(dest ...any) error
}

// queryer is the minimal query surface. *pgxpool.Pool satisfies it via
// pgxPoolQueryer; tests substitute stubs to observe SQL and arguments without a
// live PostgreSQL connection.
type queryer interface {
	QueryRow(ctx context.Context, sql string, args ...any) row
}

// PostgresRepository is the dual-pool concrete Repository. The scope-bound
// invoice_no resolution runs on the read-only pool; the authoritative mutation
// runs on the app pool. The two run on separate connections, but that split is
// safe because the mutation function re-reads the row FOR UPDATE and enforces
// the version and PENDING invariants itself — the read-only step only fences
// scope.
type PostgresRepository struct {
	app      queryer
	readonly queryer
}

// NewPostgresRepository builds the concrete Repository from the app pool
// (w2cpay_api, EXECUTE on payments.cancel_unfunded_invoice) and the read-only
// pool (w2cpay_readonly, SELECT on payments.invoices).
func NewPostgresRepository(app, readonly *pgxpool.Pool) (*PostgresRepository, error) {
	if app == nil || readonly == nil {
		return nil, ErrInvalidConfiguration
	}
	return &PostgresRepository{
		app:      pgxPoolQueryer{pool: app},
		readonly: pgxPoolQueryer{pool: readonly},
	}, nil
}

// newPostgresRepository is a package-internal seam for tests.
func newPostgresRepository(app, readonly queryer) (*PostgresRepository, error) {
	if isNilValue(app) || isNilValue(readonly) {
		return nil, ErrInvalidConfiguration
	}
	return &PostgresRepository{app: app, readonly: readonly}, nil
}

func (repository *PostgresRepository) CancelUnfundedInvoice(
	ctx context.Context,
	command Command,
) (RepositoryResult, error) {
	if repository == nil || isNilValue(repository.app) ||
		isNilValue(repository.readonly) {
		return RepositoryResult{}, ErrUnavailable
	}
	if ctx == nil {
		return RepositoryResult{}, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return RepositoryResult{}, err
	}

	// Step 1 (read-only pool): scope-bound invoice_no -> (id, merchant_id).
	invoiceID, merchantID, err := repository.resolve(ctx, command)
	if err != nil {
		return RepositoryResult{}, err
	}

	// Step 2 (app pool): the authoritative SECURITY DEFINER mutation.
	var (
		outID  string
		result RepositoryResult
	)
	err = repository.app.QueryRow(
		ctx,
		cancelInvoiceSQL,
		invoiceID,
		command.ExpectedVersion,
		command.UserID,
		command.Reason,
	).Scan(&outID, &result.InvoiceNo, &result.Status, &result.InvoiceVersion)
	if err != nil {
		return RepositoryResult{}, mapMutationError(ctx, err)
	}

	// Step 3: the mutation must have touched exactly the invoice resolved under
	// the actor's scope. Any drift is a defense-in-depth failure, not a result.
	if outID != invoiceID {
		return RepositoryResult{}, ErrUnavailable
	}
	result.MerchantID = merchantID
	return result, nil
}

func (repository *PostgresRepository) resolve(
	ctx context.Context,
	command Command,
) (string, string, error) {
	var invoiceID, merchantID string
	err := repository.readonly.QueryRow(
		ctx,
		resolveInvoiceSQL,
		command.ScopePlatformAllowed,
		command.ScopeMerchantIDs,
		command.InvoiceNo,
	).Scan(&invoiceID, &merchantID)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", "", ctxErr
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return "", "", ErrNotFound
		}
		return "", "", ErrUnavailable
	}
	return invoiceID, merchantID, nil
}

// mapMutationError collapses every database failure to a sentinel, never
// leaking a raw driver or SQLSTATE detail to the caller. 42501
// (insufficient_privilege) and any unrecognized code become an opaque
// ErrUnavailable.
func mapMutationError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "40001":
			return ErrVersionConflict
		case "23514":
			return ErrInvalidState
		case "22023":
			return ErrInvalidRequest
		case "P0002":
			return ErrNotFound
		}
		return ErrUnavailable
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return ErrUnavailable
}

type pgxPoolQueryer struct {
	pool *pgxpool.Pool
}

func (queryer pgxPoolQueryer) QueryRow(
	ctx context.Context,
	sql string,
	args ...any,
) row {
	return queryer.pool.QueryRow(ctx, sql, args...)
}

var _ Repository = (*PostgresRepository)(nil)
