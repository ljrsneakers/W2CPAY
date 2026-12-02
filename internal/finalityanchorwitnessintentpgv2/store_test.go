package finalityanchorwitnessintentpgv2

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

func TestStoreCarriesKnownNewAndExactExistingV2(t *testing.T) {
	fixture := newStoreFixtureV2(
		t, "principal.candidate", "intent.store", "effect-store", "idem.store", "request.store",
	)
	for _, test := range []struct {
		disposition finalityanchorwitnessintentv2.InsertDispositionV2
		status      finalityanchorwitnessintentv2.CreationStatusV2
		hasPermit   bool
	}{
		{finalityanchorwitnessintentv2.InsertKnownNewV2, finalityanchorwitnessintentv2.CreationKnownNewDispatchPermitV2, true},
		{finalityanchorwitnessintentv2.InsertExistingExactV2, finalityanchorwitnessintentv2.CreationExistingResolveOnlyV2, false},
	} {
		store, dbtx := successfulFakeStoreV2(t, fixture, test.disposition)
		creator, err := finalityanchorwitnessintentv2.NewCreatorV2(store)
		if err != nil {
			t.Fatal(err)
		}
		result := creator.Create(context.Background(), fixture.spec)
		status, err := result.StatusV2()
		if err != nil || status != test.status {
			t.Fatalf("status=%q err=%v", status, err)
		}
		_, permitErr := result.DispatchPermitV2()
		if test.hasPermit != (permitErr == nil) {
			t.Fatalf("permit error=%v has=%v", permitErr, test.hasPermit)
		}
		queries, commits, rollbacks := dbtx.countsV2()
		if queries != 3 || commits != 1 || rollbacks != 0 {
			t.Fatalf("queries=%d commits=%d rollbacks=%d", queries, commits, rollbacks)
		}
	}
}

func TestCommitClassificationNeverReplaysOrMintsOnAmbiguityV2(t *testing.T) {
	fixture := newStoreFixtureV2(
		t, "principal.candidate", "intent.commit", "effect-commit", "idem.commit", "request.commit",
	)
	tests := []struct {
		name     string
		err      error
		expected finalityanchorwitnessintentv2.CreationStatusV2
	}{
		{"explicit rollback", pgx.ErrTxCommitRollback, finalityanchorwitnessintentv2.CreationUnavailableV2},
		{"safe before send", safeBeforeSendErrorV2{}, finalityanchorwitnessintentv2.CreationUnavailableV2},
		{"safe wrapper before send", safeBeforeSendWrapperV2{cause: context.Canceled}, finalityanchorwitnessintentv2.CreationUnavailableV2},
		{"serialization rollback", &pgconn.PgError{Severity: "ERROR", Code: "40P01"}, finalityanchorwitnessintentv2.CreationUnavailableV2},
		{"constraint invariant", &pgconn.PgError{Severity: "ERROR", Code: "23514"}, finalityanchorwitnessintentv2.CreationConflictManualV2},
		{"exact conflict", &pgconn.PgError{Severity: "ERROR", Code: "P2001"}, finalityanchorwitnessintentv2.CreationConflictManualV2},
		{"connection exception", &pgconn.PgError{Severity: "ERROR", Code: "08006"}, finalityanchorwitnessintentv2.CreationUnknownV2},
		{"fatal overrides constraint", &pgconn.PgError{Severity: "FATAL", Code: "23514"}, finalityanchorwitnessintentv2.CreationUnknownV2},
		{"transport EOF", io.EOF, finalityanchorwitnessintentv2.CreationUnknownV2},
		{"EOF dominates joined rollback", errors.Join(io.EOF, pgx.ErrTxCommitRollback), finalityanchorwitnessintentv2.CreationUnknownV2},
		{"EOF dominates joined safe wrapper", errors.Join(safeBeforeSendWrapperV2{cause: context.Canceled}, io.EOF), finalityanchorwitnessintentv2.CreationUnknownV2},
		{"EOF dominates joined invariant", errors.Join(io.EOF, &pgconn.PgError{Code: "23514"}), finalityanchorwitnessintentv2.CreationUnknownV2},
		{"unclassified", errors.New("lost commit completion"), finalityanchorwitnessintentv2.CreationUnknownV2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, dbtx := successfulFakeStoreV2(t, fixture, finalityanchorwitnessintentv2.InsertKnownNewV2)
			dbtx.commitErr = test.err
			creator, err := finalityanchorwitnessintentv2.NewCreatorV2(store)
			if err != nil {
				t.Fatal(err)
			}
			result := creator.Create(context.Background(), fixture.spec)
			status, statusErr := result.StatusV2()
			if statusErr != nil || status != test.expected {
				t.Fatalf("status=%q err=%v expected=%q", status, statusErr, test.expected)
			}
			if _, err := result.DispatchPermitV2(); !errors.Is(err, finalityanchorwitnessintentv2.ErrPermitInvalidV2) {
				t.Fatalf("ambiguous/failing result exposed permit: %v", err)
			}
			queries, commits, _ := dbtx.countsV2()
			if queries != 3 || commits != 1 {
				t.Fatalf("queries=%d commits=%d", queries, commits)
			}
		})
	}
}

func TestPreCommitCallbackAndConfigurationBoundariesV2(t *testing.T) {
	fixture := newStoreFixtureV2(
		t, "principal.candidate", "intent.boundary", "effect-boundary", "idem.boundary", "request.boundary",
	)
	if _, err := New(nil, ConfigV2{PrincipalID: fixture.view.PrincipalID, Mode: ModeCreatorV2}); !errors.Is(err, ErrInvalidConfigurationV2) {
		t.Fatalf("nil pool error=%v", err)
	}
	if _, err := newStoreV2(&fakeStarterV2{}, ConfigV2{PrincipalID: "BAD", Mode: ModeCreatorV2}); !errors.Is(err, ErrInvalidConfigurationV2) {
		t.Fatalf("bad principal error=%v", err)
	}
	if _, err := newStoreV2(&fakeStarterV2{}, ConfigV2{PrincipalID: fixture.view.PrincipalID, Mode: "MUTATOR"}); !errors.Is(err, ErrInvalidConfigurationV2) {
		t.Fatalf("bad mode error=%v", err)
	}

	beginUnavailable, err := newStoreV2(&fakeStarterV2{err: errors.New("pool down")}, ConfigV2{
		PrincipalID: fixture.view.PrincipalID, Mode: ModeCreatorV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	creator, _ := finalityanchorwitnessintentv2.NewCreatorV2(beginUnavailable)
	result := creator.Create(context.Background(), fixture.spec)
	status, _ := result.StatusV2()
	if status != finalityanchorwitnessintentv2.CreationUnavailableV2 {
		t.Fatalf("begin status=%q", status)
	}

	for _, behavior := range []fakeBehaviorV2{
		{beginOK: false},
		{beginErr: &pgconn.PgError{Code: "42501"}},
		{beginOK: true, loadErr: &pgconn.PgError{Code: "P2001"}},
		{beginOK: true, disposition: string(finalityanchorwitnessintentv2.InsertKnownNewV2), insertErr: &pgconn.PgError{Code: "P2002"}},
	} {
		dbtx := &fakeDatabaseTransactionV2{fixture: fixture, behavior: behavior}
		store, constructErr := newStoreV2(&fakeStarterV2{tx: dbtx}, ConfigV2{
			PrincipalID: fixture.view.PrincipalID, Mode: ModeCreatorV2,
		})
		if constructErr != nil {
			t.Fatal(constructErr)
		}
		creator, _ := finalityanchorwitnessintentv2.NewCreatorV2(store)
		result := creator.Create(context.Background(), fixture.spec)
		status, statusErr := result.StatusV2()
		if statusErr != nil || status != finalityanchorwitnessintentv2.CreationConflictManualV2 {
			t.Fatalf("behavior=%+v status=%q err=%v", behavior, status, statusErr)
		}
		_, commits, rollbacks := dbtx.countsV2()
		if commits != 0 || rollbacks != 1 {
			t.Fatalf("commits=%d rollbacks=%d", commits, rollbacks)
		}
	}
}

func TestStoreUsesReadCommittedReadWriteAndRollsBackCallbackOnceV2(t *testing.T) {
	fixture := newStoreFixtureV2(
		t, "principal.candidate", "intent.callback", "effect-callback", "idem.callback", "request.callback",
	)
	dbtx := &fakeDatabaseTransactionV2{fixture: fixture, behavior: fakeBehaviorV2{beginOK: true}}
	starter := &fakeStarterV2{tx: dbtx}
	store, err := newStoreV2(starter, ConfigV2{PrincipalID: fixture.view.PrincipalID, Mode: ModeCreatorV2})
	if err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("callback stopped")
	calls := 0
	err = store.WithLinearizableIntentCreation(context.Background(), fixture.spec, func(finalityanchorwitnessintentv2.TransactionV2) error {
		calls++
		return sentinel
	})
	if !errors.Is(err, sentinel) || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	starter.mu.Lock()
	options := append([]pgx.TxOptions(nil), starter.options...)
	starter.mu.Unlock()
	if len(options) != 1 || options[0].IsoLevel != pgx.ReadCommitted || options[0].AccessMode != pgx.ReadWrite {
		t.Fatalf("options=%+v", options)
	}
	_, commits, rollbacks := dbtx.countsV2()
	if commits != 0 || rollbacks != 1 {
		t.Fatalf("commits=%d rollbacks=%d", commits, rollbacks)
	}
}
