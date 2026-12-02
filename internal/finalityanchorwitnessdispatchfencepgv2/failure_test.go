package finalityanchorwitnessdispatchfencepgv2

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

func TestArmStoreCompletionAndPreCommitBoundariesV2(t *testing.T) {
	fixture := newFlowFixtureV2(t, "arm-boundaries")
	spec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(fixture.selector)
	if err != nil {
		t.Fatal(err)
	}
	callbackToken := errors.New("callback token")
	tests := []struct {
		name          string
		starter       *flowStarterV2
		deadline      bool
		callbackError error
		want          error
		rollbackCalls int
		commitCalls   int
	}{
		{
			name: "begin", starter: &flowStarterV2{}, deadline: true,
			want: finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2,
		},
		{
			name: "configure", starter: &flowStarterV2{transactions: []*flowTransactionV2{{execErr: io.EOF}}},
			deadline: true, want: finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2,
			rollbackCalls: 1,
		},
		{
			name: "callback exact rollback", starter: &flowStarterV2{transactions: []*flowTransactionV2{{}}},
			deadline: true, callbackError: callbackToken, want: callbackToken, rollbackCalls: 1,
		},
		{
			name: "callback rollback failure", starter: &flowStarterV2{transactions: []*flowTransactionV2{{
				rollbackErrors: []error{io.EOF, nil},
			}}}, deadline: true, callbackError: callbackToken,
			want: finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2, rollbackCalls: 2,
		},
		{
			name: "missing deadline", starter: &flowStarterV2{transactions: []*flowTransactionV2{{}}},
			want: finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2, rollbackCalls: 1,
		},
		{
			name: "commit unknown", starter: &flowStarterV2{transactions: []*flowTransactionV2{{commitErr: io.EOF}}},
			deadline: true, want: finalityanchorwitnessdispatchfencev2.ErrCommitUnknownV2, commitCalls: 1,
		},
		{
			name: "commit proven unsent", starter: &flowStarterV2{transactions: []*flowTransactionV2{{
				commitErr: safeBeforeSendErrorV2{},
			}}}, deadline: true,
			want: finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2, commitCalls: 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var ctx context.Context = context.Background()
			var cancel context.CancelFunc = func() {}
			if test.deadline {
				ctx, cancel = context.WithTimeout(ctx, finalityanchorwitnessdispatchfencev2.FenceArmBudgetV2)
			}
			defer cancel()
			store := &armStoreV2{
				starter: test.starter, principalID: fixture.selector.PrincipalID, mode: ModeFencedDispatcherV2,
			}
			returned := store.WithLinearizableFenceArm(ctx, spec, func(
				finalityanchorwitnessdispatchfencev2.ArmTransactionV2,
			) error {
				return test.callbackError
			})
			if test.callbackError == callbackToken && test.want == callbackToken {
				if returned != callbackToken {
					t.Fatalf("callback identity=%v", returned)
				}
			} else if !errors.Is(returned, test.want) {
				t.Fatalf("returned=%v want=%v", returned, test.want)
			}
			if len(test.starter.transactions) > 0 {
				tx := test.starter.transactions[0]
				if tx.rollbackCalls != test.rollbackCalls || tx.commitCalls != test.commitCalls {
					t.Fatalf("rollback=%d/%d commit=%d/%d", tx.rollbackCalls, test.rollbackCalls,
						tx.commitCalls, test.commitCalls)
				}
			}
		})
	}
}

func TestArmTransactionRejectsLoadAndInsertDriftV2(t *testing.T) {
	fixture := newFlowFixtureV2(t, "arm-transaction")
	spec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(fixture.selector)
	if err != nil {
		t.Fatal(err)
	}
	otherFixture := newFlowFixtureV2(t, "arm-transaction-other")
	otherSpec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(otherFixture.selector)
	if err != nil {
		t.Fatal(err)
	}
	tx := &armTransactionV2{
		dbtx: &flowTransactionV2{}, principalID: fixture.selector.PrincipalID,
		mode: ModeFencedDispatcherV2, spec: spec,
	}
	if _, err = tx.LoadCurrentArmAuthorityForUpdate(context.Background(), otherSpec); !errors.Is(err, finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2) {
		t.Fatalf("cross-spec load=%v", err)
	}
	tx.dbtx = &flowTransactionV2{queryErr: io.EOF}
	if _, err = tx.LoadCurrentArmAuthorityForUpdate(context.Background(), spec); !errors.Is(err, finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2) {
		t.Fatalf("query load=%v", err)
	}
	tx.dbtx = &flowTransactionV2{queryHook: func(string, []any) (pgx.Rows, error) {
		return &flowRowsV2{values: armAuthorityValuesFlowV2(fixture.row), count: 2}, nil
	}}
	if _, err = tx.LoadCurrentArmAuthorityForUpdate(context.Background(), spec); !errors.Is(err, finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2) {
		t.Fatalf("duplicate load=%v", err)
	}

	engine, fence, _ := armedPermitForFlowV2(t, fixture)
	_ = engine
	loadedRow := lockedArmAuthorityRowV2{
		durableIntentSHA256: fixture.row.durableIntentSHA256,
		intentID:            fixture.row.intentID, effectID: fixture.row.effectID,
		principalID: fixture.row.principalID, witnessNamespace: fixture.row.witnessNamespace,
		operation: fixture.row.operation, idempotencyKey: fixture.row.idempotencyKey,
		mutationRequestSHA256:         fixture.row.mutationRequestSHA256,
		endpointManifestSHA256:        fixture.row.endpointManifestSHA256,
		policyRevision:                fixture.row.policyRevision,
		canonicalIntentRaw:            fixture.row.canonicalIntentRaw,
		canonicalRequestRaw:           fixture.row.canonicalRequestRaw,
		currentWitnessPolicySHA256:    fixture.row.currentWitnessPolicySHA256,
		currentPrincipalBindingSHA256: fixture.row.currentPrincipalBindingSHA256,
	}
	tx = &armTransactionV2{
		dbtx:        &flowTransactionV2{queryErr: &pgconn.PgError{Code: "P2101"}},
		principalID: fixture.selector.PrincipalID, mode: ModeFencedDispatcherV2,
		spec: spec, loaded: true, row: loadedRow,
	}
	if _, err = tx.InsertOrLoadArmedFence(context.Background(), fence); !errors.Is(err, finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2) {
		t.Fatalf("insert conflict=%v", err)
	}
}

func TestArmedDelegatePreCallbackAndCompletionFailuresV2(t *testing.T) {
	tests := []struct {
		name         string
		configure    func(*flowFixtureV2, *flowStarterV2, *flowProviderV2)
		want         error
		wantCallback int
		wantProvider int
		wantRelease  int
		wantRollback int
	}{
		{
			name: "begin", configure: func(_ *flowFixtureV2, starter *flowStarterV2, _ *flowProviderV2) {
				starter.transactions = nil
			}, want: ErrStoreInvariantV2,
		},
		{
			name: "configure", configure: func(_ *flowFixtureV2, starter *flowStarterV2, _ *flowProviderV2) {
				starter.transactions[0].execErr = io.EOF
			}, want: ErrStoreInvariantV2, wantRollback: 1,
		},
		{
			name: "query", configure: func(_ *flowFixtureV2, starter *flowStarterV2, _ *flowProviderV2) {
				starter.transactions[0].queryErr = io.EOF
			}, want: ErrStoreInvariantV2, wantRollback: 1,
		},
		{
			name: "zero row", configure: func(_ *flowFixtureV2, starter *flowStarterV2, _ *flowProviderV2) {
				starter.transactions[0].queryHook = func(string, []any) (pgx.Rows, error) {
					return &flowRowsV2{}, nil
				}
			}, want: ErrStoreInvariantV2, wantRollback: 1,
		},
		{
			name: "tampered mapping", configure: func(fixture *flowFixtureV2, starter *flowStarterV2, _ *flowProviderV2) {
				fixture.row.mappingGeneration++
			}, want: ErrStoreInvariantV2, wantRollback: 1,
		},
		{
			name: "provider error with lease", configure: func(_ *flowFixtureV2, _ *flowStarterV2, provider *flowProviderV2) {
				provider.err = io.EOF
			}, want: ErrStoreInvariantV2, wantProvider: 1, wantRelease: 1, wantRollback: 1,
		},
		{
			name: "provider panic", configure: func(_ *flowFixtureV2, _ *flowStarterV2, provider *flowProviderV2) {
				provider.panicAcquire = true
			}, want: ErrStoreInvariantV2, wantProvider: 1, wantRollback: 1,
		},
		{
			name: "nil signer", configure: func(_ *flowFixtureV2, _ *flowStarterV2, provider *flowProviderV2) {
				provider.lease.signer = nil
			}, want: ErrStoreInvariantV2, wantProvider: 1, wantRelease: 1, wantRollback: 1,
		},
		{
			name: "signer panic", configure: func(_ *flowFixtureV2, _ *flowStarterV2, provider *flowProviderV2) {
				provider.lease.panicSigner = true
			}, want: ErrStoreInvariantV2, wantProvider: 1, wantRelease: 1, wantRollback: 1,
		},
		{
			name: "release unknown", configure: func(_ *flowFixtureV2, _ *flowStarterV2, provider *flowProviderV2) {
				provider.lease.releaseErrors = []error{io.EOF, nil}
			}, want: ErrCompletionUnknownV2, wantCallback: 1, wantProvider: 1,
			wantRelease: 2, wantRollback: 1,
		},
		{
			name: "rollback unknown", configure: func(_ *flowFixtureV2, starter *flowStarterV2, _ *flowProviderV2) {
				starter.transactions[0].rollbackErrors = []error{io.EOF, nil}
			}, want: ErrCompletionUnknownV2, wantCallback: 1, wantProvider: 1,
			wantRelease: 1, wantRollback: 2,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newFlowFixtureV2(t, "armed-"+stringsSafeFlowV2(test.name))
			engine, fence, permit := armedPermitForFlowV2(t, fixture)
			transaction := &flowTransactionV2{}
			starter := &flowStarterV2{transactions: []*flowTransactionV2{transaction}}
			lease := &flowLeaseV2{signer: fixture.signer}
			provider := &flowProviderV2{lease: lease}
			transaction.queryHook = armedRowsHookFlowV2(&fixture, fence)
			test.configure(&fixture, starter, provider)
			delegate := &armedEndpointStoreV2{
				starter: starter, credentials: mustCredentialBrokerV2(t, provider), principalID: fixture.selector.PrincipalID,
				mode: ModeFencedDispatcherV2, engine: engine,
			}
			callbacks := 0
			err := delegate.WithArmedCurrentEndpointForDispatch(
				context.Background(), fence, permit,
				func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error {
					callbacks++
					return nil
				},
			)
			if !errors.Is(err, test.want) || callbacks != test.wantCallback ||
				provider.calls != test.wantProvider || lease.releaseCalls != test.wantRelease ||
				transaction.rollbackCalls != test.wantRollback {
				t.Fatalf("err=%v callback=%d provider=%d release=%d rollback=%d",
					err, callbacks, provider.calls, lease.releaseCalls, transaction.rollbackCalls)
			}
		})
	}
}

func TestMaterialTamperAndProtectedHelperFailuresV2(t *testing.T) {
	fixture := newFlowFixtureV2(t, "material-tamper")
	if !fixture.row.matchesSelectorV2(fixture.selector) {
		t.Fatal("valid fixture rejected")
	}
	for _, mutate := range []func(*lockedEndpointRowV2){
		func(row *lockedEndpointRowV2) { row.canonicalIntentRaw = []byte("{}") },
		func(row *lockedEndpointRowV2) { row.manifestRaw = []byte("{}") },
		func(row *lockedEndpointRowV2) { row.canonicalServerCABundleRaw = []byte("{}") },
		func(row *lockedEndpointRowV2) { row.credentialLocator = "pkcs11:forbidden" },
		func(row *lockedEndpointRowV2) { row.clientCertificateChainDER = [][]byte{[]byte("bad DER")} },
	} {
		row := fixture.row
		mutate(&row)
		if row.matchesSelectorV2(fixture.selector) {
			if _, err := row.credentialSelectorV2(); err == nil {
				if _, err = row.prevalidatePublicMaterialV2(); err == nil {
					t.Fatal("tampered public material accepted")
				}
			}
		}
	}
	var typedNil *inertSignerV2
	if !nilInterfaceV2(typedNil) || !nilInterfaceV2(nil) || nilInterfaceV2(7) {
		t.Fatal("typed nil detector drifted")
	}
	panicProvider := &flowProviderV2{panicAcquire: true}
	panicLocator := LockedCredentialLocatorV2{
		credentialLocator: "credential.fixture", principalID: "principal.candidate", mappingGeneration: 1,
		clientCertificateSPKISHA256: digestAFixtureV2,
	}
	if _, err := acquireCredentialLeaseV2(mustCredentialBrokerV2(t, panicProvider), context.Background(), panicLocator, digestBFixtureV2); err == nil {
		t.Fatal("provider panic escaped")
	}
	panicLease := &flowLeaseV2{panicSigner: true, panicRelease: true}
	if _, err := signerFromLeaseV2(panicLease); err == nil {
		t.Fatal("signer panic escaped")
	}
	if err := releaseCredentialLeaseV2(panicLease, context.Background()); err == nil {
		t.Fatal("release panic escaped")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	completionCtx, completionCancel := completionContextV2(ctx)
	defer completionCancel()
	if completionCtx.Err() != nil {
		t.Fatalf("manual cancellation leaked into completion: %v", completionCtx.Err())
	}
}

func armedPermitForFlowV2(
	t *testing.T,
	fixture flowFixtureV2,
) (
	*finalityanchorwitnessdispatchfencev2.ArmEngineV2,
	finalityanchorwitnessdispatchfencev2.ArmedFenceV2,
	finalityanchorwitnessdispatchfencev2.ArmedDispatchPermitV2,
) {
	t.Helper()
	engine, err := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(permitArmStoreV2{
		currentWitnessPolicySHA256: fixture.row.currentWitnessPolicySHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(fixture.selector)
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Arm(context.Background(), spec)
	fence, err := result.ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	permit, err := result.DispatchPermitV2()
	if err != nil {
		t.Fatal(err)
	}
	return engine, fence, permit
}

func armedRowsHookFlowV2(
	fixture *flowFixtureV2,
	fence finalityanchorwitnessdispatchfencev2.ArmedFenceV2,
) func(string, []any) (pgx.Rows, error) {
	return func(sql string, _ []any) (pgx.Rows, error) {
		if sql != loadArmedEndpointSQLV2 {
			return nil, errors.New("unexpected armed SQL")
		}
		raw, err := fence.CanonicalCopyV2()
		if err != nil {
			return nil, err
		}
		digest, err := fence.SHA256V2()
		if err != nil {
			return nil, err
		}
		values := endpointValuesFlowV2(fixture.row)
		values = append(values,
			finalityanchorwitnessdispatchfencev2.FencePhaseArmedV2, raw, digest,
			fixture.row.currentPrincipalBindingSHA256, fixture.row.serverCAGeneration,
			fixture.row.serverCABundleSHA256, fixture.row.mappingGeneration,
			fixture.row.mappingClientSPKISHA256,
		)
		return &flowRowsV2{values: values, count: 1}, nil
	}
}

func TestBudgetConstantsRemainComposedV2(t *testing.T) {
	if AcquisitionBudgetV2 != 4*time.Second || CredentialLoadBudgetV2 != AcquisitionBudgetV2 ||
		CompletionBudgetV2 != 5*time.Second || ArmCompletionReserveV2 != 2*time.Second {
		t.Fatalf("budgets drifted: acquisition=%v credential=%v completion=%v arm=%v",
			AcquisitionBudgetV2, CredentialLoadBudgetV2, CompletionBudgetV2, ArmCompletionReserveV2)
	}
}
