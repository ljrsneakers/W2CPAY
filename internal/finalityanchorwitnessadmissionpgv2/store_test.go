package finalityanchorwitnessadmissionpgv2

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
)

type testStarterV2 struct {
	tx  *testDatabaseTxV2
	err error
}

func (value testStarterV2) BeginTx(context.Context, pgx.TxOptions) (databaseTransactionV2, error) {
	if value.err != nil {
		return nil, value.err
	}
	return value.tx, nil
}

type testDatabaseTxV2 struct {
	barrier       bool
	commitErr     error
	rollbackErr   error
	commitCalls   int
	rollbackCalls int
}

func (*testDatabaseTxV2) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}

func (*testDatabaseTxV2) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected query")
}

func (value *testDatabaseTxV2) QueryRow(context.Context, string, ...any) pgx.Row {
	return testRowV2{scan: func(destinations ...any) error {
		if len(destinations) != 1 {
			return errors.New("unexpected scan")
		}
		*destinations[0].(*bool) = value.barrier
		return nil
	}}
}

func (value *testDatabaseTxV2) Commit(context.Context) error {
	value.commitCalls++
	return value.commitErr
}

func (value *testDatabaseTxV2) Rollback(context.Context) error {
	value.rollbackCalls++
	return value.rollbackErr
}

type testRowV2 struct{ scan func(...any) error }

func (value testRowV2) Scan(destinations ...any) error { return value.scan(destinations...) }

func TestStoreConfigurationAndTransactionLifecycleV2(t *testing.T) {
	if store, err := New(nil, ConfigV2{}); store != nil || !errors.Is(err, ErrInvalidConfigurationV2) {
		t.Fatalf("nil pool store=%v err=%v", store, err)
	}
	if store, err := newStoreV2(testStarterV2{}, ConfigV2{PrincipalID: "principal.test", Mode: "OTHER"}); store != nil || !errors.Is(err, ErrInvalidConfigurationV2) {
		t.Fatalf("wrong mode store=%v err=%v", store, err)
	}

	handle, _ := finalityanchorwitnessadmissionv2.NewIntentHandleV2("intent.test")
	key, _ := finalityanchorexactledgerv2.NewKeyV2(finalityanchorexactledgerv2.KeyFieldsV2{
		PrincipalID: "principal.test", IdempotencyKey: "idem.test",
	})
	sentinel := errors.New("callback stopped")
	dbtx := &testDatabaseTxV2{barrier: true}
	store, err := newStoreV2(testStarterV2{tx: dbtx}, ConfigV2{PrincipalID: "principal.test", Mode: ModeAdmissionV2})
	if err != nil {
		t.Fatal(err)
	}
	callbackCalls := 0
	err = store.WithLinearizableAdmissionTransaction(context.Background(), handle, key, func(finalityanchorwitnessadmissionv2.TransactionV2) error {
		callbackCalls++
		return sentinel
	})
	if !errors.Is(err, sentinel) || callbackCalls != 1 || dbtx.rollbackCalls != 1 || dbtx.commitCalls != 0 {
		t.Fatalf("err=%v callbacks=%d rollback=%d commit=%d", err, callbackCalls, dbtx.rollbackCalls, dbtx.commitCalls)
	}
}

func TestCommitUnknownDominatesJoinedEvidenceV2(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want error
	}{
		{name: "known rollback", err: pgx.ErrTxCommitRollback, want: finalityanchorwitnessadmissionv2.ErrPreCommitUnavailableV2},
		{name: "transport dominates rollback", err: errors.Join(io.EOF, pgx.ErrTxCommitRollback), want: finalityanchorwitnessadmissionv2.ErrCommitUnknownV2},
		{name: "transport dominates invariant", err: errors.Join(io.EOF, &pgconn.PgError{Code: "23514"}), want: finalityanchorwitnessadmissionv2.ErrCommitUnknownV2},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := classifyCommitErrorV2(test.err); !errors.Is(got, test.want) {
				t.Fatalf("got=%v want=%v", got, test.want)
			}
		})
	}
}

func TestConsumptionResolutionRollbackAckLossOnlyPreservesPositiveJoinV2(t *testing.T) {
	sentinel := errors.New("callback stopped")
	for _, test := range []struct {
		name           string
		positiveJoined bool
		callbackErr    error
		rollbackErr    error
		want           error
	}{
		{name: "positive exact", positiveJoined: true, rollbackErr: io.EOF},
		{name: "positive callback error", positiveJoined: true, callbackErr: sentinel, rollbackErr: io.EOF, want: sentinel},
		{name: "resolve-only absence", rollbackErr: io.EOF, want: finalityanchorwitnessadmissionv2.ErrConsumptionResolutionUnknownV2},
		{name: "known rollback", rollbackErr: nil},
		{name: "already closed", rollbackErr: pgx.ErrTxClosed},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := consumptionResolutionCompletionV2(test.positiveJoined, test.callbackErr, test.rollbackErr)
			if !errors.Is(got, test.want) || (test.want == nil && got != nil) {
				t.Fatalf("got=%v want=%v", got, test.want)
			}
		})
	}
}
