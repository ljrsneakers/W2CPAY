package noncepurge

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type postgresRowFunc func(...any) error

func (row postgresRowFunc) Scan(destinations ...any) error {
	return row(destinations...)
}

type postgresCall struct {
	query string
	args  []any
}

type transactionStub struct {
	execCalls     []postgresCall
	queryCalls    []postgresCall
	rows          []pgx.Row
	execErr       error
	commitErr     error
	rollbackErr   error
	committed     bool
	rolledBack    bool
	rollbackCtxOK bool
}

func (stub *transactionStub) Exec(
	_ context.Context,
	query string,
	args ...any,
) (pgconn.CommandTag, error) {
	stub.execCalls = append(stub.execCalls, postgresCall{
		query: query,
		args:  append([]any(nil), args...),
	})
	return pgconn.CommandTag{}, stub.execErr
}

func (stub *transactionStub) QueryRow(
	_ context.Context,
	query string,
	args ...any,
) pgx.Row {
	stub.queryCalls = append(stub.queryCalls, postgresCall{
		query: query,
		args:  append([]any(nil), args...),
	})
	if len(stub.rows) == 0 {
		return postgresRowFunc(func(...any) error {
			return errors.New("unexpected QueryRow")
		})
	}
	row := stub.rows[0]
	stub.rows = stub.rows[1:]
	return row
}

func (stub *transactionStub) Commit(context.Context) error {
	stub.committed = true
	return stub.commitErr
}

func (stub *transactionStub) Rollback(ctx context.Context) error {
	stub.rolledBack = true
	stub.rollbackCtxOK = ctx != nil && ctx.Err() == nil
	return stub.rollbackErr
}

func TestPostgresPurgerSetsServerTimeoutLocksAndPurgesAllEvidence(t *testing.T) {
	tx := &transactionStub{
		rows: []pgx.Row{
			postgresRowFunc(func(destinations ...any) error {
				*destinations[0].(*bool) = true
				return nil
			}),
			postgresRowFunc(func(destinations ...any) error {
				*destinations[0].(*int32) = 7
				return nil
			}),
			postgresRowFunc(func(destinations ...any) error {
				*destinations[0].(*int32) = 11
				return nil
			}),
		},
	}
	purger := newTransactionTestPurger(t, tx)

	result, err := purger.Purge(purgeTestContext(t), 50)
	if err != nil {
		t.Fatal(err)
	}
	if result != (Result{
		Acquired:               true,
		APINoncesDeleted:       7,
		QuoteCandidatesDeleted: 11,
	}) {
		t.Fatalf("result = %+v", result)
	}
	if !tx.committed || tx.rolledBack {
		t.Fatalf(
			"transaction completion: committed=%v rolled_back=%v",
			tx.committed,
			tx.rolledBack,
		)
	}
	if len(tx.execCalls) != 1 ||
		!strings.Contains(tx.execCalls[0].query, "statement_timeout") ||
		len(tx.execCalls[0].args) != 1 ||
		!strings.HasSuffix(tx.execCalls[0].args[0].(string), "ms") {
		t.Fatalf("statement timeout calls = %#v", tx.execCalls)
	}
	if len(tx.queryCalls) != 3 {
		t.Fatalf("query calls = %#v", tx.queryCalls)
	}
	if !strings.Contains(
		tx.queryCalls[0].query,
		"pg_try_advisory_xact_lock",
	) {
		t.Fatalf("lock query = %q", tx.queryCalls[0].query)
	}
	if !reflect.DeepEqual(
		tx.queryCalls[0].args,
		[]any{advisoryLockNamespace, advisoryLockResource},
	) {
		t.Fatalf("lock args = %#v", tx.queryCalls[0].args)
	}
	if !strings.Contains(
		tx.queryCalls[1].query,
		"auth.purge_expired_api_nonces",
	) ||
		!reflect.DeepEqual(tx.queryCalls[1].args, []any{50}) {
		t.Fatalf("purge call = %#v", tx.queryCalls[1])
	}
	if !strings.Contains(
		tx.queryCalls[2].query,
		"pricing.purge_expired_payment_intent_quote_candidates_v1",
	) ||
		!reflect.DeepEqual(tx.queryCalls[2].args, []any{50}) {
		t.Fatalf("quote candidate purge call = %#v", tx.queryCalls[2])
	}
}

func TestPostgresPurgerDoesNotCallFunctionWhenLockIsContended(t *testing.T) {
	tx := &transactionStub{
		rows: []pgx.Row{
			postgresRowFunc(func(destinations ...any) error {
				*destinations[0].(*bool) = false
				return nil
			}),
		},
	}
	purger := newTransactionTestPurger(t, tx)

	result, err := purger.Purge(purgeTestContext(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if result != (Result{Acquired: false}) {
		t.Fatalf("result = %+v", result)
	}
	if len(tx.queryCalls) != 1 ||
		!strings.Contains(
			tx.queryCalls[0].query,
			"pg_try_advisory_xact_lock",
		) {
		t.Fatalf("passive transaction queries = %#v", tx.queryCalls)
	}
	if !tx.committed || tx.rolledBack {
		t.Fatalf(
			"passive completion: committed=%v rolled_back=%v",
			tx.committed,
			tx.rolledBack,
		)
	}
}

func TestPostgresPurgerRollsBackWithIndependentCleanupContext(t *testing.T) {
	tx := &transactionStub{
		rows: []pgx.Row{
			postgresRowFunc(func(...any) error {
				return context.DeadlineExceeded
			}),
		},
	}
	purger := newTransactionTestPurger(t, tx)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	cancel()

	_, err := purger.Purge(ctx, 1)
	if err == nil {
		t.Fatal("expected canceled purge error")
	}
	if !tx.rolledBack || !tx.rollbackCtxOK || tx.committed {
		t.Fatalf(
			"rollback evidence: rolled_back=%v cleanup_context=%v committed=%v",
			tx.rolledBack,
			tx.rollbackCtxOK,
			tx.committed,
		)
	}
}

func TestPostgresPurgerFailsClosedOnInvalidDeletionCount(t *testing.T) {
	testCases := []struct {
		name               string
		apiNoncesDeleted   int32
		quoteDeleted       int32
		expectedQueryCalls int
	}{
		{
			name:               "negative API nonce count",
			apiNoncesDeleted:   -1,
			expectedQueryCalls: 2,
		},
		{
			name:               "API nonce count exceeds batch",
			apiNoncesDeleted:   2,
			expectedQueryCalls: 2,
		},
		{
			name:               "negative quote candidate count",
			quoteDeleted:       -1,
			expectedQueryCalls: 3,
		},
		{
			name:               "quote candidate count exceeds batch",
			quoteDeleted:       2,
			expectedQueryCalls: 3,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			tx := &transactionStub{
				rows: []pgx.Row{
					postgresRowFunc(func(destinations ...any) error {
						*destinations[0].(*bool) = true
						return nil
					}),
					postgresRowFunc(func(destinations ...any) error {
						*destinations[0].(*int32) =
							testCase.apiNoncesDeleted
						return nil
					}),
					postgresRowFunc(func(destinations ...any) error {
						*destinations[0].(*int32) = testCase.quoteDeleted
						return nil
					}),
				},
			}
			purger := newTransactionTestPurger(t, tx)

			_, err := purger.Purge(purgeTestContext(t), 1)
			if err == nil || !errors.Is(err, ErrContractViolation) {
				t.Fatalf("invalid count error = %v", err)
			}
			if !tx.rolledBack || tx.committed {
				t.Fatalf(
					"invalid count completion: committed=%v rolled_back=%v",
					tx.committed,
					tx.rolledBack,
				)
			}
			if len(tx.queryCalls) != testCase.expectedQueryCalls {
				t.Fatalf(
					"query count = %d, want %d",
					len(tx.queryCalls),
					testCase.expectedQueryCalls,
				)
			}
		})
	}
}

func TestPostgresPurgerRollsBackBothEvidencePurgesWhenSecondFails(
	t *testing.T,
) {
	quotePurgeErr := errors.New("quote candidate purge unavailable")
	tx := &transactionStub{
		rows: []pgx.Row{
			postgresRowFunc(func(destinations ...any) error {
				*destinations[0].(*bool) = true
				return nil
			}),
			postgresRowFunc(func(destinations ...any) error {
				*destinations[0].(*int32) = 1
				return nil
			}),
			postgresRowFunc(func(...any) error {
				return quotePurgeErr
			}),
		},
	}
	purger := newTransactionTestPurger(t, tx)

	_, err := purger.Purge(purgeTestContext(t), 10)
	if !errors.Is(err, quotePurgeErr) {
		t.Fatalf("second purge error = %v", err)
	}
	if !tx.rolledBack || tx.committed {
		t.Fatalf(
			"atomic completion: committed=%v rolled_back=%v",
			tx.committed,
			tx.rolledBack,
		)
	}
	if len(tx.queryCalls) != 3 {
		t.Fatalf("query calls = %#v", tx.queryCalls)
	}
}

func TestPostgresPurgerValidatesDependenciesInputsAndBeginFailure(t *testing.T) {
	var nilPool *pgxpool.Pool
	if _, err := NewPostgresPurger(nilPool); err == nil {
		t.Fatal("expected nil pool error")
	}
	if _, err := newPostgresPurger(nil); err == nil {
		t.Fatal("expected nil transaction starter error")
	}

	beginErr := errors.New("database unavailable")
	purger, err := newPostgresPurger(
		func(context.Context) (transaction, error) {
			return nil, beginErr
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := purger.Purge(purgeTestContext(t), 1); !errors.Is(err, beginErr) {
		t.Fatalf("begin error = %v", err)
	}
	for _, batchSize := range []int{0, MaxBatchSize + 1} {
		if _, err := purger.Purge(
			purgeTestContext(t),
			batchSize,
		); err == nil || !errors.Is(err, ErrContractViolation) {
			t.Fatalf("batch error for %d = %v", batchSize, err)
		}
	}
	if _, err := purger.Purge(nil, 1); err == nil {
		t.Fatal("expected nil context error")
	}
	if _, err := purger.Purge(context.Background(), 1); err == nil ||
		!errors.Is(err, ErrContractViolation) {
		t.Fatalf("missing deadline error = %v", err)
	}

	var nilPurger *PostgresPurger
	if _, err := nilPurger.Purge(purgeTestContext(t), 1); err == nil {
		t.Fatal("expected nil repository error")
	}
}

func newTransactionTestPurger(
	t *testing.T,
	tx transaction,
) *PostgresPurger {
	t.Helper()
	purger, err := newPostgresPurger(
		func(context.Context) (transaction, error) {
			return tx, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return purger
}

func purgeTestContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	t.Cleanup(cancel)
	return ctx
}
