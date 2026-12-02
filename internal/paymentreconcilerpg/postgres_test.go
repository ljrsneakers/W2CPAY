package paymentreconcilerpg

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/paymentreconciler"
)

type scanFunc func(...any) error

func (function scanFunc) Scan(destinations ...any) error {
	return function(destinations...)
}

type queryCall struct {
	query     string
	arguments []any
}

type queryerStub struct {
	calls []queryCall
	row   rowScanner
}

func (stub *queryerStub) QueryRow(
	_ context.Context,
	query string,
	arguments ...any,
) rowScanner {
	stub.calls = append(stub.calls, queryCall{
		query:     query,
		arguments: append([]any(nil), arguments...),
	})
	return stub.row
}

func TestNewRepositoryRejectsNilDependencies(t *testing.T) {
	t.Parallel()

	if _, err := NewRepository(nil); !errors.Is(
		err,
		paymentreconciler.ErrInvalidConfiguration,
	) {
		t.Fatalf("NewRepository(nil) error = %v", err)
	}
	var typedNil *queryerStub
	if _, err := newRepository(typedNil); !errors.Is(
		err,
		paymentreconciler.ErrInvalidConfiguration,
	) {
		t.Fatalf("newRepository(typed nil) error = %v", err)
	}
}

func TestCheckBoundaryUsesOnlyIdentityPreflight(t *testing.T) {
	t.Parallel()

	stub := &queryerStub{
		row: scanFunc(func(destinations ...any) error {
			if len(destinations) != 4 {
				t.Fatalf("Scan destinations = %d, want 4", len(destinations))
			}
			*destinations[0].(*int32) = 0
			*destinations[1].(*string) = "w2cpay_reconciler_login"
			*destinations[2].(*string) = "w2cpay_reconciler_login"
			*destinations[3].(*bool) = true
			return nil
		}),
	}
	repository, err := newRepository(stub)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.CheckBoundary(context.Background()); err != nil {
		t.Fatalf("CheckBoundary() error = %v", err)
	}
	if len(stub.calls) != 1 ||
		stub.calls[0].query != boundarySQL ||
		len(stub.calls[0].arguments) != 0 {
		t.Fatalf("boundary calls = %#v", stub.calls)
	}
	normalized := strings.ToLower(boundarySQL)
	for _, required := range []string{
		"w2cpay_reconciler_login",
		"w2cpay_reconciler",
		"pg_catalog.pg_auth_members",
		"login_role.rolcanlogin",
		"not capability_role.rolcanlogin",
		"membership.inherit_option",
		"not membership.set_option",
		"current_setting('search_path')",
		"search_path=pg_catalog, payments",
	} {
		if !strings.Contains(normalized, required) {
			t.Fatalf(
				"boundary SQL lacks required %q: %q",
				required,
				boundarySQL,
			)
		}
	}
	if strings.Contains(normalized, "pg_has_role") {
		t.Fatalf("boundary SQL accepts transitive membership: %q", boundarySQL)
	}
	for _, forbidden := range []string{
		" insert ",
		" update ",
		" delete ",
		"payments.",
		"chain.",
		"infra.",
		"invoice",
		"blockchain_transactions",
		"allocation",
		"outbox",
		"webhook",
	} {
		if strings.Contains(" "+normalized, forbidden) {
			t.Fatalf(
				"boundary SQL contains forbidden %q: %q",
				forbidden,
				boundarySQL,
			)
		}
	}
}

func TestCheckBoundaryRejectsUnsafeSession(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		maxPrepared int32
		sessionUser string
		currentUser string
		strict      bool
	}{
		{
			name:        "prepared transactions",
			maxPrepared: 1,
			sessionUser: "w2cpay_reconciler_login",
			currentUser: "w2cpay_reconciler_login",
			strict:      true,
		},
		{
			name:        "set role",
			sessionUser: "w2cpay_reconciler_login",
			currentUser: "w2cpay_reconciler",
			strict:      true,
		},
		{
			name:        "drifted identity graph",
			sessionUser: "w2cpay_reconciler_login",
			currentUser: "w2cpay_reconciler_login",
			strict:      false,
		},
		{
			name:        "wrong login",
			sessionUser: "unexpected_reconciler_login",
			currentUser: "unexpected_reconciler_login",
			strict:      true,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			stub := &queryerStub{
				row: scanFunc(func(destinations ...any) error {
					*destinations[0].(*int32) = test.maxPrepared
					*destinations[1].(*string) = test.sessionUser
					*destinations[2].(*string) = test.currentUser
					*destinations[3].(*bool) = test.strict
					return nil
				}),
			}
			repository, err := newRepository(stub)
			if err != nil {
				t.Fatal(err)
			}
			if err := repository.CheckBoundary(
				context.Background(),
			); !errors.Is(err, paymentreconciler.ErrInvalidContract) {
				t.Fatalf("CheckBoundary() error = %v", err)
			}
		})
	}
}

func TestReconcileCallsExactAggregateFunction(t *testing.T) {
	t.Parallel()

	stub := &queryerStub{
		row: int64Row(t, 9, 2, 3, 4),
	}
	repository, err := newRepository(stub)
	if err != nil {
		t.Fatal(err)
	}
	result, err := repository.Reconcile(context.Background(), 25)
	want := paymentreconciler.BatchResult{
		Examined:  9,
		Escalated: 2,
		Appended:  3,
		Skipped:   4,
	}
	if err != nil || result != want {
		t.Fatalf("Reconcile() = %#v, %v", result, err)
	}
	if len(stub.calls) != 1 ||
		stub.calls[0].query != processReconciliationSQL ||
		!reflect.DeepEqual(stub.calls[0].arguments, []any{25}) {
		t.Fatalf("reconciliation calls = %#v", stub.calls)
	}

	normalized := strings.ToLower(processReconciliationSQL)
	if strings.Count(
		normalized,
		"payments.process_paid_reconciliation_v1",
	) != 1 ||
		strings.Count(normalized, "$1::integer") != 1 {
		t.Fatalf("unexpected reconciliation SQL: %q", processReconciliationSQL)
	}
	for _, forbidden := range []string{
		" insert ",
		" update ",
		" delete ",
		" invoices",
		"blockchain_transactions",
		"payment_allocations",
		"outbox_events",
		" amount",
		" address",
		" txid",
	} {
		if strings.Contains(" "+normalized, forbidden) {
			t.Fatalf(
				"reconciliation SQL contains forbidden %q: %q",
				forbidden,
				processReconciliationSQL,
			)
		}
	}
}

func TestReconcileValidatesLimitAndContextWithoutQuery(t *testing.T) {
	t.Parallel()

	for _, limit := range []int{
		paymentreconciler.MinBatchSize - 1,
		paymentreconciler.MaxBatchSize + 1,
	} {
		stub := &queryerStub{}
		repository, err := newRepository(stub)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repository.Reconcile(
			context.Background(),
			limit,
		); !errors.Is(err, paymentreconciler.ErrInvalidConfiguration) {
			t.Fatalf("Reconcile(%d) error = %v", limit, err)
		}
		if len(stub.calls) != 0 {
			t.Fatalf("limit %d issued calls %#v", limit, stub.calls)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stub := &queryerStub{}
	repository, err := newRepository(stub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Reconcile(
		ctx,
		10,
	); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Reconcile() error = %v", err)
	}
}

func TestReconcileRejectsImpossibleCounters(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		values []int64
	}{
		{
			name:   "examined exceeds limit",
			values: []int64{11, 2, 3, 6},
		},
		{
			name:   "negative category",
			values: []int64{2, -1, 1, 2},
		},
		{
			name:   "categories disagree",
			values: []int64{5, 1, 1, 1},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			stub := &queryerStub{
				row: int64Row(t, test.values...),
			}
			repository, err := newRepository(stub)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := repository.Reconcile(
				context.Background(),
				10,
			); !errors.Is(err, paymentreconciler.ErrInvalidContract) {
				t.Fatalf("Reconcile() error = %v", err)
			}
		})
	}
}

func TestDatabaseErrorsAreClassifiedAndRedacted(t *testing.T) {
	t.Parallel()

	for _, code := range []string{"42501", "42883", "XX000"} {
		if err := databaseError(
			context.Background(),
			"operation",
			&pgconn.PgError{Code: code},
		); !errors.Is(err, paymentreconciler.ErrInvalidContract) {
			t.Fatalf("SQLSTATE %s error = %v", code, err)
		}
	}
	for _, code := range []string{"08006", "40001", "57P03"} {
		if err := databaseError(
			context.Background(),
			"operation",
			&pgconn.PgError{Code: code},
		); !errors.Is(err, paymentreconciler.ErrDatabaseUnavailable) {
			t.Fatalf("SQLSTATE %s error = %v", code, err)
		}
	}

	const sensitive = "password=should-not-leak"
	err := databaseError(
		context.Background(),
		"operation",
		errors.New(sensitive),
	)
	if !errors.Is(err, paymentreconciler.ErrInvalidContract) ||
		strings.Contains(err.Error(), sensitive) {
		t.Fatalf("database error = %v", err)
	}
}

func TestRepositoryInterfaceHasOnlyAggregateInputs(t *testing.T) {
	t.Parallel()

	repositoryType := reflect.TypeOf(
		(*paymentreconciler.Repository)(nil),
	).Elem()
	for index := 0; index < repositoryType.NumMethod(); index++ {
		method := repositoryType.Method(index)
		for input := 0; input < method.Type.NumIn(); input++ {
			inputType := method.Type.In(input)
			if inputType != reflect.TypeOf((*context.Context)(nil)).Elem() &&
				inputType.Kind() != reflect.Int {
				t.Fatalf(
					"Repository.%s input %s crosses boundary",
					method.Name,
					inputType,
				)
			}
		}
	}
}

func int64Row(t *testing.T, values ...int64) rowScanner {
	t.Helper()
	return scanFunc(func(destinations ...any) error {
		if len(destinations) != len(values) {
			t.Fatalf(
				"Scan destinations = %d, want %d",
				len(destinations),
				len(values),
			)
		}
		for index, destination := range destinations {
			pointer, ok := destination.(*int64)
			if !ok {
				t.Fatalf(
					"destination %d type = %T, want *int64",
					index,
					destination,
				)
			}
			*pointer = values[index]
		}
		return nil
	})
}
