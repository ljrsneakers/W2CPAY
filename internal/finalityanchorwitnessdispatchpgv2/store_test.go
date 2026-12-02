package finalityanchorwitnessdispatchpgv2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

func TestStoreExactRowCallbackAndRollbackOnlyV2(t *testing.T) {
	fixture := newStoreFixtureV2(t, "success")
	events := []string{}
	rows := &fakeRowsV2{row: fixture.row, count: 1}
	tx := &fakeDatabaseTransactionV2{rows: rows, events: &events}
	starter := &fakeStarterV2{tx: tx, events: &events}
	lease := &fakeLeaseV2{signer: fixture.signer, events: &events}
	provider := &fakeProviderV2{lease: lease, events: &events}
	store, err := newStoreV2(starter, provider, ConfigV2{
		PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	err = store.WithCurrentEndpointForDispatch(
		context.Background(), fixture.selector,
		func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
			calls++
			events = append(events, "callback")
			return nil
		},
	)
	if err != nil || calls != 1 || tx.rollbackCalls != 1 || lease.releaseCalls != 1 ||
		lease.signerCalls != 1 || provider.calls != 1 {
		t.Fatalf("success boundary err=%v callback=%d rollback=%d release=%d signer=%d provider=%d",
			err, calls, tx.rollbackCalls, lease.releaseCalls, lease.signerCalls, provider.calls)
	}
	expectedEvents := []string{"begin", "configure", "query", "acquire", "signer", "callback", "release", "rollback"}
	if !reflect.DeepEqual(events, expectedEvents) {
		t.Fatalf("event order=%v expected=%v", events, expectedEvents)
	}
	if tx.execSQL != configureDispatchTransactionSQLV2 || tx.querySQL != loadCurrentEndpointSQLV2 ||
		len(tx.queryArguments) != 12 || tx.queryArguments[5] != fixture.selector.PrincipalID {
		t.Fatalf("fixed SQL ABI drifted: exec=%q query=%q args=%#v", tx.execSQL, tx.querySQL, tx.queryArguments)
	}
	if len(starter.options) != 1 || starter.options[0].IsoLevel != pgx.ReadCommitted ||
		starter.options[0].AccessMode != pgx.ReadWrite {
		t.Fatalf("transaction options=%#v", starter.options)
	}
	if provider.locator.CredentialLocatorV2() != fixture.row.credentialLocator ||
		provider.locator.PrincipalIDV2() != fixture.selector.PrincipalID ||
		provider.locator.MappingGenerationV2() != uint64(fixture.row.mappingGeneration) ||
		provider.locator.ClientCertificateSPKISHA256V2() != fixture.row.mappingClientSPKISHA256 {
		t.Fatalf("locked locator drifted: %v", provider.locator)
	}
}

func TestCallbackErrorReturnsExactIdentityOnlyAfterDoubleAckV2(t *testing.T) {
	fixture := newStoreFixtureV2(t, "callback")
	lease := &fakeLeaseV2{signer: fixture.signer}
	tx := &fakeDatabaseTransactionV2{rows: &fakeRowsV2{row: fixture.row, count: 1}}
	store, err := newStoreV2(&fakeStarterV2{tx: tx}, &fakeProviderV2{lease: lease}, ConfigV2{
		PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	callbackErr := errors.New("private callback token")
	returned := store.WithCurrentEndpointForDispatch(
		context.Background(), fixture.selector,
		func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error { return callbackErr },
	)
	if returned != callbackErr || lease.releaseCalls != 1 || tx.rollbackCalls != 1 {
		t.Fatalf("exact identity lost: returned=%v release=%d rollback=%d", returned, lease.releaseCalls, tx.rollbackCalls)
	}
}

func TestCompletionFailureIsAlwaysUnknownAndBestEffortCleanupRunsV2(t *testing.T) {
	tests := []struct {
		name           string
		releaseErrors  []error
		rollbackErrors []error
		releaseCalls   int
		rollbackCalls  int
	}{
		{name: "release ack lost", releaseErrors: []error{io.EOF, nil}, releaseCalls: 2, rollbackCalls: 1},
		{name: "rollback ack lost", rollbackErrors: []error{io.EOF, nil}, releaseCalls: 1, rollbackCalls: 2},
		{name: "both ack lost", releaseErrors: []error{io.EOF, nil}, rollbackErrors: []error{io.EOF, nil}, releaseCalls: 2, rollbackCalls: 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newStoreFixtureV2(t, strings.ReplaceAll(test.name, " ", "-"))
			lease := &fakeLeaseV2{signer: fixture.signer, releaseErrors: append([]error(nil), test.releaseErrors...)}
			tx := &fakeDatabaseTransactionV2{
				rows:           &fakeRowsV2{row: fixture.row, count: 1},
				rollbackErrors: append([]error(nil), test.rollbackErrors...),
			}
			store, err := newStoreV2(&fakeStarterV2{tx: tx}, &fakeProviderV2{lease: lease}, ConfigV2{
				PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
			})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			err = store.WithCurrentEndpointForDispatch(
				context.Background(), fixture.selector,
				func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
					calls++
					return nil
				},
			)
			if !errors.Is(err, ErrCompletionUnknownV2) || calls != 1 ||
				lease.releaseCalls != test.releaseCalls || tx.rollbackCalls != test.rollbackCalls {
				t.Fatalf("err=%v calls=%d release=%d rollback=%d", err, calls, lease.releaseCalls, tx.rollbackCalls)
			}
		})
	}
}

func TestPreCallbackDriftNeverTouchesCredentialOrCallbackV2(t *testing.T) {
	base := newStoreFixtureV2(t, "drift")
	other := newStoreFixtureV2(t, "other")
	tests := []struct {
		name  string
		row   lockedEndpointRowV2
		count int
	}{
		{name: "duplicate SQL rows", row: base.row, count: 2},
		{name: "durable raw scalar cross swap", row: func() lockedEndpointRowV2 {
			value := base.row
			value.canonicalIntentRaw = other.row.canonicalIntentRaw
			return value
		}(), count: 1},
		{name: "root principal binding drift", row: func() lockedEndpointRowV2 {
			value := base.row
			value.currentPrincipalBindingSHA256 = other.row.currentPrincipalBindingSHA256
			return value
		}(), count: 1},
		{name: "canonical request binding cross swap", row: func() lockedEndpointRowV2 {
			value := base.row
			value.canonicalRequestRaw = other.row.canonicalRequestRaw
			return value
		}(), count: 1},
		{name: "invalid canonical CA", row: func() lockedEndpointRowV2 {
			value := base.row
			value.canonicalServerCABundleRaw = []byte("{}")
			return value
		}(), count: 1},
		{name: "manifest raw tamper", row: func() lockedEndpointRowV2 {
			value := base.row
			value.manifestRaw = []byte("{}")
			return value
		}(), count: 1},
		{name: "mapping generation tamper", row: func() lockedEndpointRowV2 {
			value := base.row
			value.mappingGeneration++
			return value
		}(), count: 1},
		{name: "client certificate DER tamper", row: func() lockedEndpointRowV2 {
			value := base.row
			value.clientCertificateChainDER = [][]byte{[]byte("not-DER")}
			return value
		}(), count: 1},
		{name: "locator path syntax", row: func() lockedEndpointRowV2 {
			value := base.row
			value.credentialLocator = "pkcs11:unsafe"
			return value
		}(), count: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider := &fakeProviderV2{lease: &fakeLeaseV2{signer: base.signer}}
			tx := &fakeDatabaseTransactionV2{rows: &fakeRowsV2{row: test.row, count: test.count}}
			store, err := newStoreV2(&fakeStarterV2{tx: tx}, provider, ConfigV2{
				PrincipalID: base.selector.PrincipalID, Mode: ModeDispatcherV2,
			})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			err = store.WithCurrentEndpointForDispatch(
				context.Background(), base.selector,
				func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
					calls++
					return nil
				},
			)
			if !errors.Is(err, ErrCurrentEndpointUnavailableV2) || calls != 0 || provider.calls != 0 ||
				tx.rollbackCalls != 1 {
				t.Fatalf("err=%v callback=%d provider=%d rollback=%d", err, calls, provider.calls, tx.rollbackCalls)
			}
		})
	}
}

func TestEveryPreCallbackBoundaryIsZeroCallbackV2(t *testing.T) {
	fixture := newStoreFixtureV2(t, "boundary")
	tests := []struct {
		name     string
		starter  *fakeStarterV2
		provider *fakeProviderV2
		ctx      context.Context
	}{
		{name: "begin", starter: &fakeStarterV2{err: io.EOF}, provider: &fakeProviderV2{}, ctx: context.Background()},
		{name: "exec", starter: &fakeStarterV2{tx: &fakeDatabaseTransactionV2{execErr: io.EOF}}, provider: &fakeProviderV2{}, ctx: context.Background()},
		{name: "query", starter: &fakeStarterV2{tx: &fakeDatabaseTransactionV2{queryErr: io.EOF}}, provider: &fakeProviderV2{}, ctx: context.Background()},
		{name: "scan", starter: &fakeStarterV2{tx: &fakeDatabaseTransactionV2{rows: &fakeRowsV2{row: fixture.row, count: 1, scanErr: io.EOF}}}, provider: &fakeProviderV2{}, ctx: context.Background()},
		{name: "rows error", starter: &fakeStarterV2{tx: &fakeDatabaseTransactionV2{rows: &fakeRowsV2{row: fixture.row, count: 1, err: io.EOF}}}, provider: &fakeProviderV2{}, ctx: context.Background()},
		{name: "zero row", starter: &fakeStarterV2{tx: &fakeDatabaseTransactionV2{rows: &fakeRowsV2{row: fixture.row, count: 0}}}, provider: &fakeProviderV2{}, ctx: context.Background()},
		{name: "expired acquisition", starter: &fakeStarterV2{tx: &fakeDatabaseTransactionV2{}}, provider: &fakeProviderV2{}, ctx: func() context.Context {
			ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			cancel()
			return ctx
		}()},
		{name: "provider error with lease", starter: &fakeStarterV2{tx: &fakeDatabaseTransactionV2{rows: &fakeRowsV2{row: fixture.row, count: 1}}}, provider: &fakeProviderV2{
			lease: &fakeLeaseV2{signer: fixture.signer}, err: io.EOF,
		}, ctx: context.Background()},
		{name: "provider panic", starter: &fakeStarterV2{tx: &fakeDatabaseTransactionV2{rows: &fakeRowsV2{row: fixture.row, count: 1}}}, provider: &fakeProviderV2{panicAcquire: true}, ctx: context.Background()},
		{name: "signer accessor panic", starter: &fakeStarterV2{tx: &fakeDatabaseTransactionV2{rows: &fakeRowsV2{row: fixture.row, count: 1}}}, provider: &fakeProviderV2{
			lease: &fakeLeaseV2{signer: fixture.signer, panicSigner: true},
		}, ctx: context.Background()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store, err := newStoreV2(test.starter, test.provider, ConfigV2{
				PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
			})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			err = store.WithCurrentEndpointForDispatch(
				test.ctx, fixture.selector,
				func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
					calls++
					return nil
				},
			)
			if !errors.Is(err, ErrCurrentEndpointUnavailableV2) || calls != 0 {
				t.Fatalf("err=%v callback=%d", err, calls)
			}
			if test.provider.lease != nil {
				if lease, ok := test.provider.lease.(*fakeLeaseV2); ok && test.provider.calls > 0 &&
					lease.releaseCalls != 1 {
					t.Fatalf("non-nil acquired lease not released: %d", lease.releaseCalls)
				}
			}
		})
	}
}

func TestCallbackPanicStillRunsRollbackAndReleaseV2(t *testing.T) {
	fixture := newStoreFixtureV2(t, "panic")
	events := []string{}
	lease := &fakeLeaseV2{signer: fixture.signer, events: &events}
	tx := &fakeDatabaseTransactionV2{
		rows: &fakeRowsV2{row: fixture.row, count: 1}, events: &events,
	}
	store, _ := newStoreV2(
		&fakeStarterV2{tx: tx, events: &events},
		&fakeProviderV2{lease: lease, events: &events}, ConfigV2{
			PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
		})
	panicked := false
	func() {
		defer func() { panicked = recover() != nil }()
		_ = store.WithCurrentEndpointForDispatch(
			context.Background(), fixture.selector,
			func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
				panic("callback panic")
			},
		)
	}()
	if !panicked || tx.rollbackCalls != 1 || lease.releaseCalls != 1 ||
		len(events) < 2 || events[len(events)-2] != "rollback" || events[len(events)-1] != "release" {
		t.Fatalf("panic cleanup: panicked=%t rollback=%d release=%d", panicked, tx.rollbackCalls, lease.releaseCalls)
	}
}

func TestCallbackErrorPlusCompletionFailureIsUnknownV2(t *testing.T) {
	fixture := newStoreFixtureV2(t, "callback-unknown")
	lease := &fakeLeaseV2{signer: fixture.signer, releaseErrors: []error{io.EOF, nil}}
	tx := &fakeDatabaseTransactionV2{rows: &fakeRowsV2{row: fixture.row, count: 1}}
	store, _ := newStoreV2(&fakeStarterV2{tx: tx}, &fakeProviderV2{lease: lease}, ConfigV2{
		PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
	})
	callbackErr := errors.New("private callback failure")
	err := store.WithCurrentEndpointForDispatch(
		context.Background(), fixture.selector,
		func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error { return callbackErr },
	)
	if !errors.Is(err, ErrCompletionUnknownV2) || err == callbackErr {
		t.Fatalf("completion failure exposed callback retry authority: %v", err)
	}
}

func TestReleasePanicIsUnknownAndRetriedOnlyByCleanupV2(t *testing.T) {
	fixture := newStoreFixtureV2(t, "release-panic")
	lease := &fakeLeaseV2{signer: fixture.signer, panicRelease: true}
	tx := &fakeDatabaseTransactionV2{rows: &fakeRowsV2{row: fixture.row, count: 1}}
	store, _ := newStoreV2(&fakeStarterV2{tx: tx}, &fakeProviderV2{lease: lease}, ConfigV2{
		PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
	})
	err := store.WithCurrentEndpointForDispatch(
		context.Background(), fixture.selector,
		func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error { return nil },
	)
	if !errors.Is(err, ErrCompletionUnknownV2) || lease.releaseCalls != 2 || tx.rollbackCalls != 1 {
		t.Fatalf("release panic err=%v release=%d rollback=%d", err, lease.releaseCalls, tx.rollbackCalls)
	}
}

func TestTypedNilSignerFailsClosedAndReleasesLeaseV2(t *testing.T) {
	fixture := newStoreFixtureV2(t, "typed-nil")
	var typedNil *typedNilSignerV2
	lease := &fakeLeaseV2{signer: typedNil}
	provider := &fakeProviderV2{lease: lease}
	tx := &fakeDatabaseTransactionV2{rows: &fakeRowsV2{row: fixture.row, count: 1}}
	store, err := newStoreV2(&fakeStarterV2{tx: tx}, provider, ConfigV2{
		PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	err = store.WithCurrentEndpointForDispatch(
		context.Background(), fixture.selector,
		func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
			calls++
			return nil
		},
	)
	if !errors.Is(err, ErrCurrentEndpointUnavailableV2) || calls != 0 || provider.calls != 1 ||
		lease.signerCalls != 1 || lease.releaseCalls != 1 || tx.rollbackCalls != 1 {
		t.Fatalf("err=%v callback=%d provider=%d signer=%d release=%d rollback=%d",
			err, calls, provider.calls, lease.signerCalls, lease.releaseCalls, tx.rollbackCalls)
	}
}

func TestCompletionIgnoresCallerCancelButNotOuterDeadlineV2(t *testing.T) {
	t.Run("caller cancel after callback entry", func(t *testing.T) {
		fixture := newStoreFixtureV2(t, "cancel")
		lease := &fakeLeaseV2{
			signer:      fixture.signer,
			releaseHook: func(ctx context.Context) error { return ctx.Err() },
		}
		tx := &fakeDatabaseTransactionV2{
			rows:         &fakeRowsV2{row: fixture.row, count: 1},
			rollbackHook: func(ctx context.Context) error { return ctx.Err() },
		}
		store, _ := newStoreV2(&fakeStarterV2{tx: tx}, &fakeProviderV2{lease: lease}, ConfigV2{
			PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
		})
		ctx, cancel := context.WithCancel(context.Background())
		err := store.WithCurrentEndpointForDispatch(
			ctx, fixture.selector,
			func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
				cancel()
				return nil
			},
		)
		if err != nil || lease.releaseCalls != 1 || tx.rollbackCalls != 1 {
			t.Fatalf("cancel escaped into completion: err=%v release=%d rollback=%d", err, lease.releaseCalls, tx.rollbackCalls)
		}
	})

	t.Run("outer deadline expires at callback return", func(t *testing.T) {
		fixture := newStoreFixtureV2(t, "deadline")
		lease := &fakeLeaseV2{
			signer:      fixture.signer,
			releaseHook: func(ctx context.Context) error { return ctx.Err() },
		}
		tx := &fakeDatabaseTransactionV2{
			rows:         &fakeRowsV2{row: fixture.row, count: 1},
			rollbackHook: func(ctx context.Context) error { return ctx.Err() },
		}
		store, _ := newStoreV2(&fakeStarterV2{tx: tx}, &fakeProviderV2{lease: lease}, ConfigV2{
			PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		err := store.WithCurrentEndpointForDispatch(
			ctx, fixture.selector,
			func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
				<-ctx.Done()
				return nil
			},
		)
		if !errors.Is(err, ErrCompletionUnknownV2) || lease.releaseCalls != 2 || tx.rollbackCalls != 2 {
			t.Fatalf("deadline completion err=%v release=%d rollback=%d", err, lease.releaseCalls, tx.rollbackCalls)
		}
	})
}

func TestConfigurationBudgetAndLocatorRedactionV2(t *testing.T) {
	fixture := newStoreFixtureV2(t, "config")
	if _, err := newStoreV2(nil, &fakeProviderV2{}, ConfigV2{
		PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
	}); !errors.Is(err, ErrInvalidConfigurationV2) {
		t.Fatalf("nil starter accepted: %v", err)
	}
	if _, err := newStoreV2(&fakeStarterV2{}, nil, ConfigV2{
		PrincipalID: fixture.selector.PrincipalID, Mode: ModeDispatcherV2,
	}); !errors.Is(err, ErrInvalidConfigurationV2) {
		t.Fatalf("nil provider accepted: %v", err)
	}
	if AcquisitionBudgetV2 >= finalityanchorwitnessdispatchv2.DispatchBudgetV2-
		finalityanchorwitnessdispatchv2.MinimumCallbackBudgetV2 ||
		CredentialLoadBudgetV2 > AcquisitionBudgetV2 ||
		CompletionBudgetV2 != finalityanchorwitnessdispatchv2.StoreCompletionMarginV2 {
		t.Fatalf("budget proof drifted: acquisition=%v credential=%v completion=%v",
			AcquisitionBudgetV2, CredentialLoadBudgetV2, CompletionBudgetV2)
	}

	secret := "credential.never-log"
	locator := LockedCredentialLocatorV2{
		credentialLocator: secret, principalID: "principal.redacted", mappingGeneration: 8,
		clientCertificateSPKISHA256: digestFixtureV2("redacted-spki"),
	}
	rendered := fmt.Sprintf("%v %+v %#v %s %q", locator, locator, locator, locator, locator)
	if strings.Contains(rendered, secret) || !strings.Contains(rendered, "redacted") {
		t.Fatalf("locator formatting leaked: %q", rendered)
	}
	if raw, err := json.Marshal(locator); err == nil || len(raw) != 0 {
		t.Fatalf("locator JSON serialized: %q err=%v", raw, err)
	}
	if raw, err := locator.MarshalText(); err == nil || len(raw) != 0 {
		t.Fatalf("locator text serialized: %q err=%v", raw, err)
	}
	if raw, err := locator.MarshalBinary(); err == nil || len(raw) != 0 {
		t.Fatalf("locator binary serialized: %q err=%v", raw, err)
	}
}
