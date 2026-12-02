package paymentmatcherpg

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/paymentmatcher"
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
		paymentmatcher.ErrInvalidConfiguration,
	) {
		t.Fatalf("NewRepository(nil) error = %v", err)
	}
	var typedNil *queryerStub
	if _, err := newRepository(typedNil); !errors.Is(
		err,
		paymentmatcher.ErrInvalidConfiguration,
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
			*destinations[1].(*string) = "w2cpay_matcher_login"
			*destinations[2].(*string) = "w2cpay_matcher_login"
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
}

func TestCheckBoundaryRejectsUnsafeSession(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		maxPrepared int32
		sessionUser string
		currentUser string
		member      bool
	}{
		{
			name:        "prepared transactions",
			maxPrepared: 1,
			sessionUser: "w2cpay_matcher_login",
			currentUser: "w2cpay_matcher_login",
			member:      true,
		},
		{
			name:        "empty identity",
			sessionUser: "",
			currentUser: "",
			member:      true,
		},
		{
			name:        "set role",
			sessionUser: "w2cpay_matcher_login",
			currentUser: "w2cpay_matcher",
			member:      true,
		},
		{
			name:        "missing capability",
			sessionUser: "w2cpay_matcher_login",
			currentUser: "w2cpay_matcher_login",
			member:      false,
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
					*destinations[3].(*bool) = test.member
					return nil
				}),
			}
			repository, err := newRepository(stub)
			if err != nil {
				t.Fatal(err)
			}
			if err := repository.CheckBoundary(
				context.Background(),
			); !errors.Is(err, paymentmatcher.ErrInvalidContract) {
				t.Fatalf("CheckBoundary() error = %v", err)
			}
		})
	}
}

func TestProcessFinalityPassesOnlyBoundedLimit(t *testing.T) {
	t.Parallel()

	stub := &queryerStub{
		row: int64Row(t, 7, 2, 4, 1),
	}
	repository, err := newRepository(stub)
	if err != nil {
		t.Fatal(err)
	}
	result, err := repository.ProcessFinality(
		context.Background(),
		25,
	)
	if err != nil {
		t.Fatalf("ProcessFinality() error = %v", err)
	}
	want := paymentmatcher.FinalityResult{
		Evaluated: 7,
		Satisfied: 2,
		Pending:   4,
		Conflict:  1,
	}
	if result != want {
		t.Fatalf("ProcessFinality() = %#v, want %#v", result, want)
	}
	assertSingleLimitCall(
		t,
		stub.calls,
		processFinalitySQL,
		25,
	)
}

func TestProcessMatchesPassesOnlyBoundedLimit(t *testing.T) {
	t.Parallel()

	stub := &queryerStub{
		row: int64Row(t, 9, 6, 3),
	}
	repository, err := newRepository(stub)
	if err != nil {
		t.Fatal(err)
	}
	result, err := repository.ProcessMatches(
		context.Background(),
		31,
	)
	if err != nil {
		t.Fatalf("ProcessMatches() error = %v", err)
	}
	want := paymentmatcher.MatchResult{
		Scanned: 9,
		Matched: 6,
		Skipped: 3,
	}
	if result != want {
		t.Fatalf("ProcessMatches() = %#v, want %#v", result, want)
	}
	assertSingleLimitCall(
		t,
		stub.calls,
		processMatchesSQL,
		31,
	)
}

func TestProcessFunctionsRejectInvalidLimitsWithoutQuery(t *testing.T) {
	t.Parallel()

	for _, limit := range []int{
		paymentmatcher.MinBatchSize - 1,
		paymentmatcher.MaxBatchSize + 1,
	} {
		stub := &queryerStub{row: int64Row(t, 0, 0, 0, 0)}
		repository, err := newRepository(stub)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repository.ProcessFinality(
			context.Background(),
			limit,
		); !errors.Is(err, paymentmatcher.ErrInvalidConfiguration) {
			t.Fatalf("ProcessFinality(%d) error = %v", limit, err)
		}
		if _, err := repository.ProcessMatches(
			context.Background(),
			limit,
		); !errors.Is(err, paymentmatcher.ErrInvalidConfiguration) {
			t.Fatalf("ProcessMatches(%d) error = %v", limit, err)
		}
		if len(stub.calls) != 0 {
			t.Fatalf("limit %d issued calls %#v", limit, stub.calls)
		}
	}
}

func TestProcessFunctionsRejectImpossibleCounters(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		finality bool
		values   []int64
	}{
		{
			name:     "finality exceeds limit",
			finality: true,
			values:   []int64{11, 11, 0, 0},
		},
		{
			name:     "finality categories disagree",
			finality: true,
			values:   []int64{5, 2, 2, 0},
		},
		{
			name:   "match negative",
			values: []int64{2, -1, 3},
		},
		{
			name:   "match categories disagree",
			values: []int64{5, 2, 2},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			stub := &queryerStub{row: int64Row(t, test.values...)}
			repository, err := newRepository(stub)
			if err != nil {
				t.Fatal(err)
			}
			var processErr error
			if test.finality {
				_, processErr = repository.ProcessFinality(
					context.Background(),
					10,
				)
			} else {
				_, processErr = repository.ProcessMatches(
					context.Background(),
					10,
				)
			}
			if !errors.Is(
				processErr,
				paymentmatcher.ErrInvalidContract,
			) {
				t.Fatalf("process error = %v", processErr)
			}
		})
	}
}

func TestContextCancellationPreventsDatabaseCall(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stub := &queryerStub{row: int64Row(t, 0, 0, 0, 0)}
	repository, err := newRepository(stub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.ProcessFinality(
		ctx,
		10,
	); !errors.Is(err, context.Canceled) {
		t.Fatalf("ProcessFinality() error = %v", err)
	}
	if len(stub.calls) != 0 {
		t.Fatalf("canceled context issued calls %#v", stub.calls)
	}
}

func TestDatabaseErrorClassificationAndRedaction(t *testing.T) {
	t.Parallel()

	if err := databaseError(
		context.Background(),
		"operation",
		pgx.ErrNoRows,
	); !errors.Is(err, paymentmatcher.ErrInvalidContract) {
		t.Fatalf("no-row error = %v", err)
	}
	for _, code := range []string{
		"23514", // check_violation
		"42501", // insufficient_privilege
		"42883", // undefined_function
		"P0001", // raise_exception
		"55000", // object_not_in_prerequisite_state
		"XX000", // unknown server invariant: fail closed
	} {
		if err := databaseError(
			context.Background(),
			"operation",
			&pgconn.PgError{Code: code},
		); !errors.Is(err, paymentmatcher.ErrInvalidContract) {
			t.Fatalf("SQLSTATE %s error = %v", code, err)
		}
	}
	for _, code := range []string{
		"08006", // connection_failure
		"40001", // serialization_failure
		"40P01", // deadlock_detected
		"53300", // too_many_connections
		"57P03", // cannot_connect_now
	} {
		if err := databaseError(
			context.Background(),
			"operation",
			&pgconn.PgError{Code: code},
		); !errors.Is(err, paymentmatcher.ErrDatabaseUnavailable) {
			t.Fatalf("transient SQLSTATE %s error = %v", code, err)
		}
	}

	const sensitiveDriverText = "password=should-not-leak"
	err := databaseError(
		context.Background(),
		"operation",
		errors.New(sensitiveDriverText),
	)
	if !errors.Is(err, paymentmatcher.ErrInvalidContract) {
		t.Fatalf("database error = %v", err)
	}
	if strings.Contains(err.Error(), sensitiveDriverText) {
		t.Fatalf("database error retained driver text: %v", err)
	}

	if err := databaseError(
		context.Background(),
		"operation",
		io.ErrUnexpectedEOF,
	); !errors.Is(err, paymentmatcher.ErrDatabaseUnavailable) {
		t.Fatalf("unexpected EOF error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := databaseError(
		ctx,
		"operation",
		errors.New("driver"),
	); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled database error = %v", err)
	}
}

func TestMatcherSQLIsRestrictedToApprovedFunctions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		statement string
		function  string
	}{
		{
			statement: processFinalitySQL,
			function:  "chain.process_pending_finality_for_matcher_v1",
		},
		{
			statement: processMatchesSQL,
			function:  "payments.process_finalized_tron_exact_matches_v1",
		},
	}
	for _, test := range tests {
		normalized := strings.ToLower(test.statement)
		if strings.Count(normalized, test.function) != 1 ||
			strings.Count(normalized, "$1::integer") != 1 {
			t.Fatalf("unexpected matcher SQL: %q", test.statement)
		}
		for _, forbidden := range []string{
			" insert ",
			" update ",
			" delete ",
			" invoices",
			"blockchain_transactions",
			"payment_allocations",
			" fiat",
			" crypto",
			" amount",
			" address",
			" txid",
		} {
			if strings.Contains(" "+normalized, forbidden) {
				t.Fatalf(
					"matcher SQL contains forbidden %q: %q",
					forbidden,
					test.statement,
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

func assertSingleLimitCall(
	t *testing.T,
	calls []queryCall,
	wantSQL string,
	wantLimit int,
) {
	t.Helper()
	if len(calls) != 1 {
		t.Fatalf("calls = %#v, want one call", calls)
	}
	if calls[0].query != wantSQL {
		t.Fatalf("query = %q, want %q", calls[0].query, wantSQL)
	}
	if !reflect.DeepEqual(calls[0].arguments, []any{wantLimit}) {
		t.Fatalf(
			"arguments = %#v, want only limit %d",
			calls[0].arguments,
			wantLimit,
		)
	}
}
