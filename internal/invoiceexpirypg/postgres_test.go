package invoiceexpirypg

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/w2cpay/w2c-crypto-pay/internal/invoiceexpiry"
)

type fakeRow struct {
	scan func(...any) error
}

func (row fakeRow) Scan(destinations ...any) error {
	return row.scan(destinations...)
}

type fakeRows struct {
	candidates []candidate
	index      int
	err        error
}

func (rows *fakeRows) Next() bool {
	rows.index++
	return rows.index < len(rows.candidates)
}

func (rows *fakeRows) Scan(destinations ...any) error {
	selected := rows.candidates[rows.index]
	*destinations[0].(*string) = selected.id
	*destinations[1].(*int64) = selected.version
	return nil
}

func (rows *fakeRows) Err() error { return rows.err }
func (rows *fakeRows) Close()     {}

type fakeTransaction struct {
	acquired       bool
	expiryRow      fakeRow
	queries        []string
	args           [][]any
	committed      bool
	rolledBack     bool
	statementCalls int
}

func (tx *fakeTransaction) Exec(
	_ context.Context,
	query string,
	_ ...any,
) (pgconn.CommandTag, error) {
	tx.statementCalls++
	tx.queries = append(tx.queries, query)
	return pgconn.NewCommandTag("SELECT 1"), nil
}

func (tx *fakeTransaction) QueryRow(
	_ context.Context,
	query string,
	args ...any,
) rowScanner {
	tx.queries = append(tx.queries, query)
	tx.args = append(tx.args, args)
	if strings.Contains(query, "pg_try_advisory_xact_lock") {
		return fakeRow{scan: func(destinations ...any) error {
			*destinations[0].(*bool) = tx.acquired
			return nil
		}}
	}
	return tx.expiryRow
}

func (tx *fakeTransaction) Commit(context.Context) error {
	tx.committed = true
	return nil
}

func (tx *fakeTransaction) Rollback(context.Context) error {
	tx.rolledBack = true
	return nil
}

type fakeDatabase struct {
	candidates   []candidate
	transactions []*fakeTransaction
	beginIndex   int
	query        string
	queryArgs    []any
	boundary     fakeRow
}

func (database *fakeDatabase) Query(
	_ context.Context,
	query string,
	args ...any,
) (rows, error) {
	database.query = query
	database.queryArgs = args
	return &fakeRows{candidates: database.candidates, index: -1}, nil
}

func (database *fakeDatabase) QueryRow(
	_ context.Context,
	_ string,
	_ ...any,
) rowScanner {
	return database.boundary
}

func (database *fakeDatabase) Begin(context.Context) (transaction, error) {
	if database.beginIndex >= len(database.transactions) {
		return nil, errors.New("unexpected transaction")
	}
	tx := database.transactions[database.beginIndex]
	database.beginIndex++
	return tx, nil
}

func successfulExpiryRow(id, invoiceNo string, version int64) fakeRow {
	return fakeRow{scan: func(destinations ...any) error {
		*destinations[0].(*string) = id
		*destinations[1].(*string) = invoiceNo
		*destinations[2].(*string) = "EXPIRED"
		*destinations[3].(*int64) = version
		return nil
	}}
}

func TestExpireEligibleCoordinatesWorkersAndTreatsRacesAsSkipped(t *testing.T) {
	const (
		firstID  = "11111111-1111-4111-8111-111111111111"
		secondID = "22222222-2222-4222-8222-222222222222"
		thirdID  = "33333333-3333-4333-8333-333333333333"
	)
	expired := &fakeTransaction{
		acquired:  true,
		expiryRow: successfulExpiryRow(firstID, "inv_01KEXAMPLE00000000000000", 8),
	}
	contended := &fakeTransaction{acquired: false}
	raced := &fakeTransaction{
		acquired: true,
		expiryRow: fakeRow{scan: func(...any) error {
			return &pgconn.PgError{Code: "23514", Message: "invoice gained funding evidence"}
		}},
	}
	database := &fakeDatabase{
		candidates: []candidate{
			{id: firstID, version: 7},
			{id: secondID, version: 3},
			{id: thirdID, version: 5},
		},
		transactions: []*fakeTransaction{expired, contended, raced},
	}
	repository, err := newRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result, err := repository.ExpireEligible(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := invoiceexpiry.BatchResult{Examined: 3, Expired: 1, Contended: 1, Skipped: 1}
	if result != want {
		t.Fatalf("result = %#v, want %#v", result, want)
	}
	if !expired.committed || expired.rolledBack ||
		!contended.committed || contended.rolledBack ||
		raced.committed || !raced.rolledBack {
		t.Fatalf(
			"transaction outcomes: expired=%+v contended=%+v raced=%+v",
			expired,
			contended,
			raced,
		)
	}
	if len(database.queryArgs) != 1 || database.queryArgs[0] != 10 ||
		!strings.Contains(database.query, "statement_timestamp()") {
		t.Fatalf("candidate query = %q args=%#v", database.query, database.queryArgs)
	}
	if !strings.Contains(strings.Join(expired.queries, "\n"), "payments.expire_unfunded_invoice") {
		t.Fatalf("expiry function was not called: %#v", expired.queries)
	}
	if len(expired.args) != 2 || expired.args[1][0] != firstID ||
		expired.args[1][1] != int64(7) {
		t.Fatalf("expiry arguments = %#v", expired.args)
	}
}

func TestCheckBoundaryRequiresExactWorkerCapability(t *testing.T) {
	database := &fakeDatabase{boundary: fakeRow{scan: func(destinations ...any) error {
		*destinations[0].(*int32) = 0
		*destinations[1].(*string) = workerLogin
		*destinations[2].(*string) = workerLogin
		*destinations[3].(*bool) = true
		return nil
	}}}
	repository, err := newRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.CheckBoundary(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(boundarySQL, "expire_unfunded_invoice") ||
		!strings.Contains(boundarySQL, "has_any_column_privilege") ||
		!strings.Contains(boundarySQL, "session_user") ||
		workerLogin != "w2cpay_worker_login" {
		t.Fatalf("boundary query drift: %s", boundarySQL)
	}
}

func TestExpireEligibleRejectsMismatchedAuthoritativeReturnRow(t *testing.T) {
	const selectedID = "11111111-1111-4111-8111-111111111111"
	tx := &fakeTransaction{
		acquired: true,
		expiryRow: successfulExpiryRow(
			"99999999-9999-4999-8999-999999999999",
			"inv_01KEXAMPLE00000000000000",
			8,
		),
	}
	database := &fakeDatabase{
		candidates:   []candidate{{id: selectedID, version: 7}},
		transactions: []*fakeTransaction{tx},
	}
	repository, err := newRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = repository.ExpireEligible(ctx, 10)
	if !errors.Is(err, invoiceexpiry.ErrInvalidContract) {
		t.Fatalf("error = %v", err)
	}
	if tx.committed || !tx.rolledBack {
		t.Fatalf("mismatched return row was not rolled back: %+v", tx)
	}
}

func TestExpectedStateDriftCodesAreFailSafeSkips(t *testing.T) {
	for _, code := range []string{"23514", "40001", "P0002"} {
		t.Run(code, func(t *testing.T) {
			if !expectedRace(
				context.Background(),
				&pgconn.PgError{Code: code},
			) {
				t.Fatalf("SQLSTATE %s was not recognized as state drift", code)
			}
		})
	}
	if expectedRace(
		context.Background(),
		&pgconn.PgError{Code: "42501"},
	) {
		t.Fatal("permission error must not be downgraded to a race")
	}
}

func TestExpirySQLHasNoDirectInvoiceMutationOrCallerCutoff(t *testing.T) {
	combined := strings.ToLower(selectCandidatesSQL + expireInvoiceSQL)
	for _, forbidden := range []string{
		"update payments.invoices",
		"insert into payments.invoice_status_history",
		"insert into infra.outbox_events",
		"$2::timestamptz",
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("SQL exposes forbidden operation %q", forbidden)
		}
	}
	if !strings.Contains(selectCandidatesSQL, "statement_timestamp()") ||
		!strings.Contains(expireInvoiceSQL, "payments.expire_unfunded_invoice") ||
		!strings.Contains(tryInvoiceLockSQL, "pg_try_advisory_xact_lock") {
		t.Fatal("expiry SQL lost database-time, authority, or coordination fence")
	}
}
