package invoicecancel

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	testInvoiceID     = "018f3f5d-7c7e-7a00-8000-0000000000a1"
	testResolvedOwner = "018f3f5d-7c7e-7a00-8000-0000000000b2"
)

// stubRow returns preset scan values (or a preset error) without a live
// database. It supports the two destination shapes this repository scans:
// *string and *int64.
type stubRow struct {
	values []any
	err    error
}

func (row stubRow) Scan(dest ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(dest) != len(row.values) {
		return errors.New("stub scan arity mismatch")
	}
	for index, destination := range dest {
		switch target := destination.(type) {
		case *string:
			value, ok := row.values[index].(string)
			if !ok {
				return errors.New("stub scan expected string")
			}
			*target = value
		case *int64:
			value, ok := row.values[index].(int64)
			if !ok {
				return errors.New("stub scan expected int64")
			}
			*target = value
		default:
			return errors.New("stub scan unsupported destination")
		}
	}
	return nil
}

// stubQueryer records the SQL and arguments of the single call it receives and
// returns a preset row.
type stubQueryer struct {
	row     stubRow
	gotSQL  string
	gotArgs []any
	calls   int
}

func (queryer *stubQueryer) QueryRow(
	_ context.Context,
	sql string,
	args ...any,
) row {
	queryer.calls++
	queryer.gotSQL = sql
	queryer.gotArgs = args
	return queryer.row
}

func validCommand() Command {
	return Command{
		Input: Input{
			UserID:          testUserID,
			InvoiceNo:       testInvoiceNo,
			ExpectedVersion: 7,
			Reason:          testReason,
			RequestID:       "request-0001",
		},
		ActionCode:           ActionCode,
		ScopePlatformAllowed: false,
		ScopeMerchantIDs:     []string{testMerchantID},
	}
}

func newRepository(t *testing.T, app, readonly *stubQueryer) *PostgresRepository {
	t.Helper()
	repository, err := newPostgresRepository(app, readonly)
	if err != nil {
		t.Fatalf("newPostgresRepository: %v", err)
	}
	return repository
}

func TestPostgresCancelResolvesScopeThenMutates(t *testing.T) {
	readonly := &stubQueryer{
		row: stubRow{values: []any{testInvoiceID, testResolvedOwner}},
	}
	app := &stubQueryer{
		row: stubRow{values: []any{
			testInvoiceID, testInvoiceNo, cancelledStatus, int64(8),
		}},
	}
	repository := newRepository(t, app, readonly)
	command := validCommand()

	result, err := repository.CancelUnfundedInvoice(context.Background(), command)
	if err != nil {
		t.Fatalf("CancelUnfundedInvoice: %v", err)
	}

	// The mutation's four columns plus the read-only step's merchant identity.
	if result.InvoiceNo != testInvoiceNo || result.Status != cancelledStatus ||
		result.InvoiceVersion != 8 || result.MerchantID != testResolvedOwner {
		t.Fatalf("unexpected result: %+v", result)
	}

	// Step 1 must carry the scope, not the caller's path/body, as the fence.
	if readonly.calls != 1 || len(readonly.gotArgs) != 3 {
		t.Fatalf("readonly resolve call shape: calls=%d args=%v", readonly.calls, readonly.gotArgs)
	}
	if platform, ok := readonly.gotArgs[0].(bool); !ok || platform {
		t.Fatalf("scope platform flag not bound: %v", readonly.gotArgs[0])
	}
	merchants, ok := readonly.gotArgs[1].([]string)
	if !ok || len(merchants) != 1 || merchants[0] != testMerchantID {
		t.Fatalf("scope merchant set not bound: %v", readonly.gotArgs[1])
	}
	if invoiceNo, ok := readonly.gotArgs[2].(string); !ok || invoiceNo != testInvoiceNo {
		t.Fatalf("invoice_no not bound: %v", readonly.gotArgs[2])
	}

	// Step 2 must call the function with the RESOLVED id (never the invoice_no),
	// the expected version, the actor and the reason — in that order.
	if app.calls != 1 || len(app.gotArgs) != 4 {
		t.Fatalf("mutation call shape: calls=%d args=%v", app.calls, app.gotArgs)
	}
	if id, ok := app.gotArgs[0].(string); !ok || id != testInvoiceID {
		t.Fatalf("mutation not bound to resolved id: %v", app.gotArgs[0])
	}
	if version, ok := app.gotArgs[1].(int64); !ok || version != command.ExpectedVersion {
		t.Fatalf("expected version not bound: %v", app.gotArgs[1])
	}
	if actor, ok := app.gotArgs[2].(string); !ok || actor != command.UserID {
		t.Fatalf("actor not bound: %v", app.gotArgs[2])
	}
	if reason, ok := app.gotArgs[3].(string); !ok || reason != command.Reason {
		t.Fatalf("reason not bound: %v", app.gotArgs[3])
	}
}

func TestPostgresCancelResolveMissRowIsNotFoundWithoutMutation(t *testing.T) {
	readonly := &stubQueryer{row: stubRow{err: pgx.ErrNoRows}}
	app := &stubQueryer{}
	repository := newRepository(t, app, readonly)

	_, err := repository.CancelUnfundedInvoice(context.Background(), validCommand())
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
	if app.calls != 0 {
		t.Fatalf("mutation ran despite an out-of-scope/unknown invoice: calls=%d", app.calls)
	}
}

func TestPostgresCancelResolveOpaqueErrorIsUnavailable(t *testing.T) {
	readonly := &stubQueryer{row: stubRow{err: errors.New("connection reset")}}
	app := &stubQueryer{}
	repository := newRepository(t, app, readonly)

	_, err := repository.CancelUnfundedInvoice(context.Background(), validCommand())
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v, want ErrUnavailable", err)
	}
	if app.calls != 0 {
		t.Fatalf("mutation ran after a failed resolve: calls=%d", app.calls)
	}
}

func TestPostgresCancelMapsMutationSQLSTATE(t *testing.T) {
	cases := map[string]struct {
		code string
		want error
	}{
		"version conflict":      {code: "40001", want: ErrVersionConflict},
		"not eligible state":    {code: "23514", want: ErrInvalidState},
		"invalid argument":      {code: "22023", want: ErrInvalidRequest},
		"no data found":         {code: "P0002", want: ErrNotFound},
		"insufficient privilege": {code: "42501", want: ErrUnavailable},
		"unknown sqlstate":      {code: "XX000", want: ErrUnavailable},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			readonly := &stubQueryer{
				row: stubRow{values: []any{testInvoiceID, testResolvedOwner}},
			}
			app := &stubQueryer{
				row: stubRow{err: &pgconn.PgError{Code: testCase.code}},
			}
			repository := newRepository(t, app, readonly)

			_, err := repository.CancelUnfundedInvoice(
				context.Background(), validCommand(),
			)
			if !errors.Is(err, testCase.want) {
				t.Fatalf("code %s: got %v, want %v", testCase.code, err, testCase.want)
			}
		})
	}
}

func TestPostgresCancelRejectsMutationTargetDrift(t *testing.T) {
	readonly := &stubQueryer{
		row: stubRow{values: []any{testInvoiceID, testResolvedOwner}},
	}
	// The function returns a DIFFERENT out_invoice_id than the one resolved
	// under the actor's scope — a defense-in-depth failure, never a result.
	app := &stubQueryer{
		row: stubRow{values: []any{
			"018f3f5d-7c7e-7a00-8000-0000000000ff",
			testInvoiceNo, cancelledStatus, int64(8),
		}},
	}
	repository := newRepository(t, app, readonly)

	_, err := repository.CancelUnfundedInvoice(context.Background(), validCommand())
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v, want ErrUnavailable on target drift", err)
	}
}

func TestPostgresCancelContextCancellationBeatsResolve(t *testing.T) {
	readonly := &stubQueryer{
		row: stubRow{values: []any{testInvoiceID, testResolvedOwner}},
	}
	app := &stubQueryer{}
	repository := newRepository(t, app, readonly)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := repository.CancelUnfundedInvoice(ctx, validCommand())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if readonly.calls != 0 || app.calls != 0 {
		t.Fatalf("a cancelled context still issued queries: readonly=%d app=%d", readonly.calls, app.calls)
	}
}

func TestNewPostgresRepositoryRejectsNilPools(t *testing.T) {
	if _, err := NewPostgresRepository(nil, nil); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("got %v, want ErrInvalidConfiguration", err)
	}
}
