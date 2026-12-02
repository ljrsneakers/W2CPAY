package finalityanchorwitnessintentpgv2

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

func TestTransactionRejectsCallOrderAndDifferentSpecV2(t *testing.T) {
	fixture := newStoreFixtureV2(
		t, "principal.candidate", "intent.order", "effect-order", "idem.order", "request.order",
	)
	other := newStoreFixtureV2(
		t, "principal.candidate", "intent.other", "effect-other", "idem.other", "request.other",
	)
	dbtx := &fakeDatabaseTransactionV2{
		fixture:  fixture,
		behavior: fakeBehaviorV2{beginOK: true, disposition: string(finalityanchorwitnessintentv2.InsertKnownNewV2)},
	}
	store, err := newStoreV2(&fakeStarterV2{tx: dbtx}, ConfigV2{
		PrincipalID: fixture.view.PrincipalID, Mode: ModeCreatorV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = store.WithLinearizableIntentCreation(context.Background(), fixture.spec, func(value finalityanchorwitnessintentv2.TransactionV2) error {
		if _, insertErr := value.InsertOrLoadResolveOnlyIntent(context.Background(), finalityanchorwitnessintentv2.DurableIntentV2{}); !errors.Is(insertErr, ErrModeViolationV2) {
			t.Fatalf("insert before authority error=%v", insertErr)
		}
		if _, loadErr := value.LoadCurrentIntentAuthorityForUpdate(context.Background(), other.spec); !errors.Is(loadErr, finalityanchorwitnessintentv2.ErrStoreInvariantV2) {
			t.Fatalf("different spec error=%v", loadErr)
		}
		return finalityanchorwitnessintentv2.ErrIntentConflictV2
	})
	if !errors.Is(err, finalityanchorwitnessintentv2.ErrIntentConflictV2) {
		t.Fatalf("callback error=%v", err)
	}
	_, commits, rollbacks := dbtx.countsV2()
	if commits != 0 || rollbacks != 1 {
		t.Fatalf("commits=%d rollbacks=%d", commits, rollbacks)
	}
}

func TestTransactionRejectsMalformedProtectedManifestAndRowsV2(t *testing.T) {
	fixture := newStoreFixtureV2(
		t, "principal.candidate", "intent.malformed", "effect-malformed", "idem.malformed", "request.malformed",
	)
	tests := []struct {
		name     string
		behavior fakeBehaviorV2
		mutate   func(*storeFixtureV2)
	}{
		{
			name: "manifest raw differs",
			behavior: fakeBehaviorV2{beginOK: true, manifestRaw: []byte("{}"),
				disposition: string(finalityanchorwitnessintentv2.InsertKnownNewV2)},
		},
		{
			name: "manifest digest differs",
			behavior: fakeBehaviorV2{beginOK: true, manifestSHA256: digestTestV2("wrong-manifest"),
				disposition: string(finalityanchorwitnessintentv2.InsertKnownNewV2)},
		},
		{
			name:     "manifest generation invalid",
			behavior: fakeBehaviorV2{beginOK: true, disposition: string(finalityanchorwitnessintentv2.InsertKnownNewV2)},
			mutate:   func(value *storeFixtureV2) { value.manifestFields.ServerCAGeneration = 0 },
		},
		{
			name: "stored raw differs",
			behavior: fakeBehaviorV2{beginOK: true, disposition: string(finalityanchorwitnessintentv2.InsertKnownNewV2),
				storedRaw: []byte("{}")},
		},
		{
			name: "stored raw exceeds durable bound",
			behavior: fakeBehaviorV2{beginOK: true, disposition: string(finalityanchorwitnessintentv2.InsertKnownNewV2),
				storedRaw: make([]byte, finalityanchorwitnessintentv2.MaximumDurableIntentDocumentV2+1)},
		},
		{
			name:     "unknown disposition",
			behavior: fakeBehaviorV2{beginOK: true, disposition: "MUTATING"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := fixture
			if test.mutate != nil {
				test.mutate(&candidate)
			}
			dbtx := &fakeDatabaseTransactionV2{fixture: candidate, behavior: test.behavior}
			store, err := newStoreV2(&fakeStarterV2{tx: dbtx}, ConfigV2{
				PrincipalID: candidate.view.PrincipalID, Mode: ModeCreatorV2,
			})
			if err != nil {
				t.Fatal(err)
			}
			creator, _ := finalityanchorwitnessintentv2.NewCreatorV2(store)
			result := creator.Create(context.Background(), candidate.spec)
			status, statusErr := result.StatusV2()
			if statusErr != nil || status != finalityanchorwitnessintentv2.CreationConflictManualV2 {
				t.Fatalf("status=%q err=%v", status, statusErr)
			}
			if _, err := result.DispatchPermitV2(); !errors.Is(err, finalityanchorwitnessintentv2.ErrPermitInvalidV2) {
				t.Fatalf("malformed row exposed permit: %v", err)
			}
		})
	}
}

func TestTransactionScanErrorsMapConflictInvariantAndUnavailableV2(t *testing.T) {
	fixture := newStoreFixtureV2(
		t, "principal.candidate", "intent.scan", "effect-scan", "idem.scan", "request.scan",
	)
	tests := []struct {
		name     string
		behavior fakeBehaviorV2
		status   finalityanchorwitnessintentv2.CreationStatusV2
	}{
		{"load conflict", fakeBehaviorV2{beginOK: true, loadErr: &pgconn.PgError{Code: "P2001"}}, finalityanchorwitnessintentv2.CreationConflictManualV2},
		{"load invariant", fakeBehaviorV2{beginOK: true, loadErr: &pgconn.PgError{Code: "P2002"}}, finalityanchorwitnessintentv2.CreationConflictManualV2},
		{"load unavailable", fakeBehaviorV2{beginOK: true, loadErr: errors.New("connection reset")}, finalityanchorwitnessintentv2.CreationUnavailableV2},
		{"insert conflict", fakeBehaviorV2{beginOK: true, insertErr: &pgconn.PgError{Code: "P2001"}}, finalityanchorwitnessintentv2.CreationConflictManualV2},
		{"insert unavailable", fakeBehaviorV2{beginOK: true, insertErr: errors.New("connection reset")}, finalityanchorwitnessintentv2.CreationUnavailableV2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.behavior.disposition = string(finalityanchorwitnessintentv2.InsertKnownNewV2)
			dbtx := &fakeDatabaseTransactionV2{fixture: fixture, behavior: test.behavior}
			store, err := newStoreV2(&fakeStarterV2{tx: dbtx}, ConfigV2{
				PrincipalID: fixture.view.PrincipalID, Mode: ModeCreatorV2,
			})
			if err != nil {
				t.Fatal(err)
			}
			creator, _ := finalityanchorwitnessintentv2.NewCreatorV2(store)
			result := creator.Create(context.Background(), fixture.spec)
			status, statusErr := result.StatusV2()
			if statusErr != nil || status != test.status {
				t.Fatalf("status=%q err=%v expected=%q", status, statusErr, test.status)
			}
		})
	}
}

func TestStoreRejectsCrossPrincipalBeforeDatabaseV2(t *testing.T) {
	fixture := newStoreFixtureV2(
		t, "principal.other", "intent.cross", "effect-cross", "idem.cross", "request.cross",
	)
	starter := &fakeStarterV2{}
	store, err := newStoreV2(starter, ConfigV2{PrincipalID: "principal.candidate", Mode: ModeCreatorV2})
	if err != nil {
		t.Fatal(err)
	}
	creator, _ := finalityanchorwitnessintentv2.NewCreatorV2(store)
	result := creator.Create(context.Background(), fixture.spec)
	status, statusErr := result.StatusV2()
	if statusErr != nil || status != finalityanchorwitnessintentv2.CreationConflictManualV2 {
		t.Fatalf("status=%q err=%v", status, statusErr)
	}
	starter.mu.Lock()
	beginCount := len(starter.options)
	starter.mu.Unlock()
	if beginCount != 0 {
		t.Fatalf("cross principal began %d transactions", beginCount)
	}
}
