package finalityanchorexactledgerpgv2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

type fakeStarterV2 struct {
	tx      *fakeDatabaseTransactionV2
	err     error
	options []pgx.TxOptions
}

func (f *fakeStarterV2) BeginTx(_ context.Context, options pgx.TxOptions) (databaseTransactionV2, error) {
	f.options = append(f.options, options)
	if f.err != nil {
		return nil, f.err
	}
	return f.tx, nil
}

type fakeDatabaseTransactionV2 struct {
	queryRow  func(string, []any) pgx.Row
	commit    error
	commits   int
	rollbacks int
}

func (f *fakeDatabaseTransactionV2) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.NewCommandTag("SELECT 1"), nil
}

func (f *fakeDatabaseTransactionV2) QueryRow(_ context.Context, sql string, arguments ...any) pgx.Row {
	if f.queryRow == nil {
		return scanRowV2(func(...any) error { return errors.New("unexpected query") })
	}
	return f.queryRow(sql, arguments)
}

func (f *fakeDatabaseTransactionV2) Commit(context.Context) error {
	f.commits++
	return f.commit
}

func (f *fakeDatabaseTransactionV2) Rollback(context.Context) error {
	f.rollbacks++
	return nil
}

type scanRowV2 func(...any) error

func (f scanRowV2) Scan(destinations ...any) error { return f(destinations...) }

type beforeSendErrorV2 struct{}

func (beforeSendErrorV2) Error() string     { return "failed before sending commit" }
func (beforeSendErrorV2) SafeToRetry() bool { return true }

type wrappedBeforeSendErrorV2 struct{ cause error }

func (value wrappedBeforeSendErrorV2) Error() string {
	return "wrapped before-send: " + value.cause.Error()
}
func (value wrappedBeforeSendErrorV2) Unwrap() error { return value.cause }
func (wrappedBeforeSendErrorV2) SafeToRetry() bool   { return true }

func TestStoreUsesOneExplicitReadCommittedTransactionAndNeverRetriesCallback(t *testing.T) {
	dbtx := &fakeDatabaseTransactionV2{
		queryRow: func(sql string, arguments []any) pgx.Row {
			if sql != beginKeySQLV2 || len(arguments) != 3 {
				t.Fatalf("unexpected barrier query: %q %#v", sql, arguments)
			}
			return scanRowV2(func(destinations ...any) error {
				*(destinations[0].(*bool)) = true
				return nil
			})
		},
	}
	starter := &fakeStarterV2{tx: dbtx}
	store, err := newStoreV2(starter, ConfigV2{PrincipalID: "principal.candidate", Mode: ModeResolverV2})
	if err != nil {
		t.Fatalf("construct Store: %v", err)
	}
	key, err := finalityanchorexactledgerv2.NewKeyV2(finalityanchorexactledgerv2.KeyFieldsV2{
		PrincipalID: "principal.candidate", IdempotencyKey: "idem.one",
	})
	if err != nil {
		t.Fatalf("construct key: %v", err)
	}
	calls := 0
	err = store.WithLinearizableKeyTransaction(context.Background(), key, func(finalityanchorexactledgerv2.TransactionV2) error {
		calls++
		return nil
	})
	if err != nil || calls != 1 || dbtx.commits != 1 || dbtx.rollbacks != 0 {
		t.Fatalf("known commit mismatch: err=%v calls=%d commits=%d rollbacks=%d", err, calls, dbtx.commits, dbtx.rollbacks)
	}
	if len(starter.options) != 1 || starter.options[0].IsoLevel != pgx.ReadCommitted ||
		starter.options[0].AccessMode != pgx.ReadWrite {
		t.Fatalf("transaction options drifted: %#v", starter.options)
	}
}

func TestStoreCommitClassificationAndNoCallbackReplay(t *testing.T) {
	tests := []struct {
		name      string
		commitErr error
		expected  error
	}{
		{name: "explicit rollback", commitErr: pgx.ErrTxCommitRollback, expected: finalityanchorexactledgerv2.ErrPreCommitUnavailable},
		{name: "deferred invariant", commitErr: &pgconn.PgError{Code: "23514"}, expected: finalityanchorexactledgerv2.ErrStoreInvariant},
		{name: "serialization rollback", commitErr: &pgconn.PgError{Severity: "ERROR", Code: "40P01"}, expected: finalityanchorexactledgerv2.ErrPreCommitUnavailable},
		{name: "serialization CAS", commitErr: &pgconn.PgError{Severity: "ERROR", Code: "40001"}, expected: finalityanchorexactledgerv2.ErrStateCASConflict},
		{name: "permission invariant", commitErr: &pgconn.PgError{Severity: "ERROR", Code: "42501"}, expected: finalityanchorexactledgerv2.ErrStoreInvariant},
		{name: "provably before send", commitErr: beforeSendErrorV2{}, expected: finalityanchorexactledgerv2.ErrPreCommitUnavailable},
		{name: "connection exception", commitErr: &pgconn.PgError{Severity: "ERROR", Code: "08006"}, expected: finalityanchorexactledgerv2.ErrCommitUnknown},
		{name: "admin shutdown", commitErr: &pgconn.PgError{Severity: "ERROR", Code: "57P01"}, expected: finalityanchorexactledgerv2.ErrCommitUnknown},
		{name: "fatal overrides constraint code", commitErr: &pgconn.PgError{Severity: "FATAL", Code: "23514"}, expected: finalityanchorexactledgerv2.ErrCommitUnknown},
		{name: "unlocalized fatal is ambiguous", commitErr: &pgconn.PgError{Severity: "ERROR", SeverityUnlocalized: "FATAL", Code: "23514"}, expected: finalityanchorexactledgerv2.ErrCommitUnknown},
		{name: "panic is ambiguous", commitErr: &pgconn.PgError{Severity: "PANIC", Code: "XX000"}, expected: finalityanchorexactledgerv2.ErrCommitUnknown},
		{name: "unproven PostgreSQL error", commitErr: &pgconn.PgError{Severity: "ERROR", Code: "P0001"}, expected: finalityanchorexactledgerv2.ErrCommitUnknown},
		{name: "transport eof", commitErr: io.EOF, expected: finalityanchorexactledgerv2.ErrCommitUnknown},
		{name: "unclassified after commit", commitErr: errors.New("protocol result lost"), expected: finalityanchorexactledgerv2.ErrCommitUnknown},
		{
			name: "joined eof overrides explicit rollback",
			commitErr: errors.Join(
				io.EOF,
				pgx.ErrTxCommitRollback,
			),
			expected: finalityanchorexactledgerv2.ErrCommitUnknown,
		},
		{
			name: "joined eof overrides invariant",
			commitErr: errors.Join(
				io.EOF,
				&pgconn.PgError{Severity: "ERROR", Code: "23514"},
			),
			expected: finalityanchorexactledgerv2.ErrCommitUnknown,
		},
		{
			name: "wrapped joined transport remains unknown",
			commitErr: fmt.Errorf("commit failed: %w", errors.Join(
				fmt.Errorf("known rollback: %w", pgx.ErrTxCommitRollback),
				fmt.Errorf("lost acknowledgement: %w", io.EOF),
			)),
			expected: finalityanchorexactledgerv2.ErrCommitUnknown,
		},
		{
			name: "joined fatal overrides invariant",
			commitErr: errors.Join(
				&pgconn.PgError{Severity: "ERROR", Code: "23514"},
				&pgconn.PgError{Severity: "FATAL", Code: "23514"},
			),
			expected: finalityanchorexactledgerv2.ErrCommitUnknown,
		},
		{
			name: "wrapped all-known leaves remain known invariant",
			commitErr: fmt.Errorf("commit rejected: %w", errors.Join(
				pgx.ErrTxCommitRollback,
				beforeSendErrorV2{},
				&pgconn.PgError{Severity: "ERROR", Code: "23514"},
			)),
			expected: finalityanchorexactledgerv2.ErrStoreInvariant,
		},
		{
			name:      "safe wrapper dominates its canceled child",
			commitErr: wrappedBeforeSendErrorV2{cause: context.Canceled},
			expected:  finalityanchorexactledgerv2.ErrPreCommitUnavailable,
		},
		{
			name: "joined eof dominates a safe wrapper branch",
			commitErr: errors.Join(
				wrappedBeforeSendErrorV2{cause: context.Canceled},
				io.EOF,
			),
			expected: finalityanchorexactledgerv2.ErrCommitUnknown,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dbtx := &fakeDatabaseTransactionV2{
				commit: test.commitErr,
				queryRow: func(string, []any) pgx.Row {
					return scanRowV2(func(destinations ...any) error {
						*(destinations[0].(*bool)) = true
						return nil
					})
				},
			}
			store, err := newStoreV2(&fakeStarterV2{tx: dbtx}, ConfigV2{
				PrincipalID: "principal.candidate", Mode: ModeResolverV2,
			})
			if err != nil {
				t.Fatalf("construct Store: %v", err)
			}
			key, _ := finalityanchorexactledgerv2.NewKeyV2(finalityanchorexactledgerv2.KeyFieldsV2{
				PrincipalID: "principal.candidate", IdempotencyKey: "idem.commit",
			})
			calls := 0
			err = store.WithLinearizableKeyTransaction(context.Background(), key, func(finalityanchorexactledgerv2.TransactionV2) error {
				calls++
				return nil
			})
			if !errors.Is(err, test.expected) || calls != 1 || dbtx.commits != 1 {
				t.Fatalf("classification mismatch: err=%v expected=%v calls=%d commits=%d", err, test.expected, calls, dbtx.commits)
			}
		})
	}
}

func TestStoreRejectsPrincipalDriftAndResolverMutation(t *testing.T) {
	if _, err := newStoreV2(&fakeStarterV2{}, ConfigV2{PrincipalID: "BAD", Mode: ModeResolverV2}); !errors.Is(err, ErrInvalidConfigurationV2) {
		t.Fatalf("invalid principal accepted: %v", err)
	}
	store, err := newStoreV2(&fakeStarterV2{}, ConfigV2{PrincipalID: "principal.candidate", Mode: ModeResolverV2})
	if err != nil {
		t.Fatalf("construct Store: %v", err)
	}
	wrongKey, _ := finalityanchorexactledgerv2.NewKeyV2(finalityanchorexactledgerv2.KeyFieldsV2{
		PrincipalID: "principal.other", IdempotencyKey: "idem.wrong",
	})
	if err = store.WithLinearizableKeyTransaction(context.Background(), wrongKey, func(finalityanchorexactledgerv2.TransactionV2) error { return nil }); !errors.Is(err, finalityanchorexactledgerv2.ErrStoreInvariant) {
		t.Fatalf("cross-principal key accepted: %v", err)
	}
	tx := &transactionV2{
		db: &fakeDatabaseTransactionV2{}, principalID: "principal.candidate", idempotencyKey: "idem.mode",
		mode: ModeResolverV2, policyLoaded: true, lookedUp: true, loadedState: true,
	}
	key, _ := finalityanchorexactledgerv2.NewKeyV2(finalityanchorexactledgerv2.KeyFieldsV2{
		PrincipalID: "principal.candidate", IdempotencyKey: "idem.mode",
	})
	if err = tx.ReserveMissingKey(context.Background(), key); !errors.Is(err, ErrModeViolationV2) {
		t.Fatalf("resolver acquired mutation authority: %v", err)
	}
}

func TestStorePreCommitAndCallbackRollbackBoundaries(t *testing.T) {
	key, err := finalityanchorexactledgerv2.NewKeyV2(finalityanchorexactledgerv2.KeyFieldsV2{
		PrincipalID: "principal.candidate", IdempotencyKey: "idem.boundary",
	})
	if err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("callback rejected material")
	tests := []struct {
		name          string
		starter       *fakeStarterV2
		callback      func(finalityanchorexactledgerv2.TransactionV2) error
		expected      error
		expectedCalls int
		commits       int
		rollbacks     int
	}{
		{
			name: "begin unavailable", starter: &fakeStarterV2{err: errors.New("pool unavailable")},
			callback: func(finalityanchorexactledgerv2.TransactionV2) error { return nil },
			expected: finalityanchorexactledgerv2.ErrPreCommitUnavailable,
		},
		{
			name: "barrier permission rejected",
			starter: &fakeStarterV2{tx: &fakeDatabaseTransactionV2{queryRow: func(string, []any) pgx.Row {
				return scanRowV2(func(...any) error { return &pgconn.PgError{Code: "42501"} })
			}}},
			callback: func(finalityanchorexactledgerv2.TransactionV2) error { return nil },
			expected: finalityanchorexactledgerv2.ErrStoreInvariant, rollbacks: 1,
		},
		{
			name: "barrier returned false",
			starter: &fakeStarterV2{tx: &fakeDatabaseTransactionV2{queryRow: func(string, []any) pgx.Row {
				return scanRowV2(func(destinations ...any) error {
					*(destinations[0].(*bool)) = false
					return nil
				})
			}}},
			callback: func(finalityanchorexactledgerv2.TransactionV2) error { return nil },
			expected: finalityanchorexactledgerv2.ErrStoreInvariant, rollbacks: 1,
		},
		{
			name:     "callback error rolls back",
			starter:  &fakeStarterV2{tx: successfulBarrierTransactionV2()},
			callback: func(finalityanchorexactledgerv2.TransactionV2) error { return sentinel },
			expected: sentinel, expectedCalls: 1, rollbacks: 1,
		},
		{
			name:    "reserved without publication rolls back",
			starter: &fakeStarterV2{tx: successfulBarrierTransactionV2()},
			callback: func(value finalityanchorexactledgerv2.TransactionV2) error {
				value.(*transactionV2).reserved = true
				return nil
			},
			expected: finalityanchorexactledgerv2.ErrStoreInvariant, expectedCalls: 1, rollbacks: 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, constructErr := newStoreV2(test.starter, ConfigV2{
				PrincipalID: "principal.candidate", Mode: ModeMutatorV2,
			})
			if constructErr != nil {
				t.Fatalf("construct Store: %v", constructErr)
			}
			calls := 0
			executeErr := store.WithLinearizableKeyTransaction(context.Background(), key, func(tx finalityanchorexactledgerv2.TransactionV2) error {
				calls++
				return test.callback(tx)
			})
			if !errors.Is(executeErr, test.expected) || calls != test.expectedCalls {
				t.Fatalf("boundary mismatch: err=%v expected=%v calls=%d", executeErr, test.expected, calls)
			}
			if test.starter.tx != nil &&
				(test.starter.tx.commits != test.commits || test.starter.tx.rollbacks != test.rollbacks) {
				t.Fatalf("transaction close mismatch: commits=%d rollbacks=%d",
					test.starter.tx.commits, test.starter.tx.rollbacks)
			}
		})
	}
}

func TestNewRejectsNilPoolAndInvalidMode(t *testing.T) {
	if _, err := New(nil, ConfigV2{PrincipalID: "principal.candidate", Mode: ModeMutatorV2}); !errors.Is(err, ErrInvalidConfigurationV2) {
		t.Fatalf("nil pool accepted: %v", err)
	}
	if _, err := newStoreV2(&fakeStarterV2{}, ConfigV2{PrincipalID: "principal.candidate", Mode: "WRITER"}); !errors.Is(err, ErrInvalidConfigurationV2) {
		t.Fatalf("invalid mode accepted: %v", err)
	}
}

func successfulBarrierTransactionV2() *fakeDatabaseTransactionV2 {
	return &fakeDatabaseTransactionV2{queryRow: func(string, []any) pgx.Row {
		return scanRowV2(func(destinations ...any) error {
			*(destinations[0].(*bool)) = true
			return nil
		})
	}}
}
