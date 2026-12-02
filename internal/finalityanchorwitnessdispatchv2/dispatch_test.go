package finalityanchorwitnessdispatchv2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessclientv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

func TestDispatchKnownNewBindsSelectorEndpointClientAndObservationV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	permit, err := fixture.creation.DispatchPermitV2()
	if err != nil {
		t.Fatal(err)
	}
	source := &sourceFixtureV2{endpoint: fixture.endpoint}
	source.behavior = func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) error {
		if consumeErr := permit.ConsumeV2(); !errors.Is(consumeErr, finalityanchorwitnessintentv2.ErrPermitSpentV2) {
			t.Fatalf("source was called before permit consumption: %v", consumeErr)
		}
		return fn(fixture.endpoint)
	}
	client := &fakeClientFixtureV2{result: wireResultV2{
		recordRaw: fixture.record.recordRaw, completion: finalityanchorwitnessclientv2.CompletionDirectV2,
	}}
	var config finalityanchorwitnessclientv2.ConfigV2
	dispatcher := dispatcherWithFakeClientV2(t, source, client, &config)
	observation, err := dispatcher.Dispatch(context.Background(), fixture.creation)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := observation.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	intent, _ := fixture.creation.IntentV2()
	intentFields, _ := intent.FieldsV2()
	intentSHA, _ := intent.SHA256V2()
	if fields.DurableIntentSHA256 != intentSHA || fields.IntentID != intentFields.IntentID ||
		fields.EffectID != intentFields.EffectID || fields.PrincipalID != intentFields.PrincipalID ||
		fields.StateNamespace != intentFields.StateNamespace || fields.Operation != intentFields.Operation ||
		fields.IdempotencyKey != intentFields.IdempotencyKey ||
		fields.MutationRequestSHA256 != intentFields.MutationRequestSHA256 ||
		fields.WitnessEndpointManifestSHA256 != intentFields.WitnessEndpointManifestSHA256 ||
		fields.WitnessPolicyRevision != intentFields.WitnessPolicyRevision ||
		fields.Completion != string(finalityanchorwitnessclientv2.CompletionDirectV2) ||
		!bytes.Equal(fields.CanonicalRecordRaw, fixture.record.recordRaw) {
		t.Fatalf("observation fields=%+v", fields)
	}
	if source.calls != 1 || source.selector.DurableIntentSHA256 != intentSHA ||
		source.selector.IntentID != intentFields.IntentID || source.selector.EffectID != intentFields.EffectID ||
		source.selector.PrincipalID != intentFields.PrincipalID || source.selector.WitnessNamespace != intentFields.StateNamespace ||
		source.selector.Operation != intentFields.Operation || source.selector.IdempotencyKey != intentFields.IdempotencyKey ||
		source.selector.MutationRequestSHA256 != intentFields.MutationRequestSHA256 ||
		source.selector.WitnessEndpointManifestSHA256 != intentFields.WitnessEndpointManifestSHA256 ||
		source.selector.WitnessPolicyRevision != intentFields.WitnessPolicyRevision {
		t.Fatalf("selector=%+v calls=%d", source.selector, source.calls)
	}
	if client.calls != 1 || client.operation != intentFields.Operation || !bytes.Equal(client.requestRaw, intentFields.CanonicalRequestRaw) {
		t.Fatalf("client calls=%d operation=%q", client.calls, client.operation)
	}
	if config.Endpoint != "https://witness.test:443" || config.ServerName != "witness.test" ||
		config.ServerLeafSPKISHA256 != fixture.pki.serverSPKI || config.PrincipalID != "principal.primary" ||
		config.MutationTimeout != ClientMutationBudgetV2 || config.ResolveBudget != ClientResolveBudgetV2 {
		t.Fatalf("config=%+v", config)
	}
	raw, err := observation.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := observation.SHA256V2()
	if err != nil || digest != digestTestV2(raw) {
		t.Fatalf("digest=%q err=%v", digest, err)
	}
	fields.CanonicalRecordRaw[0] ^= 1
	repeated, err := observation.FieldsV2()
	if err != nil || !bytes.Equal(repeated.CanonicalRecordRaw, fixture.record.recordRaw) {
		t.Fatalf("observation alias retained: %v", err)
	}
	if _, err = dispatcher.Dispatch(context.Background(), fixture.creation); !errors.Is(err, ErrDispatchPermitV2) {
		t.Fatalf("second dispatch error=%v", err)
	}
	if source.calls != 1 || client.calls != 1 {
		t.Fatalf("second dispatch reached boundary: source=%d client=%d", source.calls, client.calls)
	}
}

func TestDispatchRejectsBeforePermitWithoutCallingBoundariesV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	source := &sourceFixtureV2{endpoint: fixture.endpoint}
	client := &fakeClientFixtureV2{}
	dispatcher := dispatcherWithFakeClientV2(t, source, client, nil)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dispatcher.Dispatch(canceled, fixture.creation); !errors.Is(err, ErrDispatchInvalidV2) {
		t.Fatalf("canceled error=%v", err)
	}
	permit, err := fixture.creation.DispatchPermitV2()
	if err != nil || permit.ConsumeV2() != nil {
		t.Fatalf("pre-CAS rejection spent permit: %v", err)
	}
	if source.calls != 0 || client.calls != 0 {
		t.Fatal("pre-CAS rejection reached boundary")
	}
	if _, err = dispatcher.Dispatch(context.Background(), finalityanchorwitnessintentv2.CreationResultV2{}); !errors.Is(err, ErrDispatchInvalidV2) {
		t.Fatalf("zero creation error=%v", err)
	}
	if _, err = NewDispatcherV2(nil); !errors.Is(err, ErrDispatchInvalidV2) {
		t.Fatalf("nil source error=%v", err)
	}
	if _, err = (*DispatcherV2)(nil).Dispatch(context.Background(), fixture.creation); !errors.Is(err, ErrDispatchInvalidV2) {
		t.Fatalf("nil dispatcher error=%v", err)
	}
}

func TestRecoveredCallbackPanicCannotDeadlockOrLookSuccessfulV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	source := &sourceFixtureV2{endpoint: fixture.endpoint}
	source.behavior = func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) (err error) {
		defer func() { _ = recover() }()
		return fn(fixture.endpoint)
	}
	dispatcher, err := NewDispatcherV2(source)
	if err != nil {
		t.Fatal(err)
	}
	dispatcher.buildClient = func(finalityanchorwitnessclientv2.ConfigV2) (dispatchClientV2, error) {
		panic("recovered callback panic")
	}
	done := make(chan error, 1)
	go func() {
		_, dispatchErr := dispatcher.Dispatch(context.Background(), fixture.creation)
		done <- dispatchErr
	}()
	select {
	case dispatchErr := <-done:
		if !errors.Is(dispatchErr, ErrSourceInvariantV2) {
			t.Fatalf("error=%v", dispatchErr)
		}
	case <-time.After(time.Second):
		t.Fatal("recovered callback panic deadlocked callback gate")
	}
}

func TestSourceCallbackAndErrorIdentityMatrixV2(t *testing.T) {
	tests := []struct {
		name      string
		behavior  func(ProtectedCurrentEndpointV2) func(context.Context, func(ProtectedCurrentEndpointV2) error) error
		clientErr error
		want      error
	}{
		{"zero callback protected failure", func(ProtectedCurrentEndpointV2) func(context.Context, func(ProtectedCurrentEndpointV2) error) error {
			return func(context.Context, func(ProtectedCurrentEndpointV2) error) error {
				return errors.New("locked current mismatch")
			}
		}, nil, ErrCurrentEndpointV2},
		{"zero callback nil", func(ProtectedCurrentEndpointV2) func(context.Context, func(ProtectedCurrentEndpointV2) error) error {
			return func(context.Context, func(ProtectedCurrentEndpointV2) error) error { return nil }
		}, nil, ErrSourceInvariantV2},
		{"double callback", func(endpoint ProtectedCurrentEndpointV2) func(context.Context, func(ProtectedCurrentEndpointV2) error) error {
			return func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) error {
				_ = fn(endpoint)
				return fn(endpoint)
			}
		}, nil, ErrDispatchUnknownV2},
		{"outer error after success", func(endpoint ProtectedCurrentEndpointV2) func(context.Context, func(ProtectedCurrentEndpointV2) error) error {
			return func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) error {
				if err := fn(endpoint); err != nil {
					return err
				}
				return errors.New("source completion failed")
			}
		}, nil, ErrDispatchUnknownV2},
		{"swallowed callback error", func(endpoint ProtectedCurrentEndpointV2) func(context.Context, func(ProtectedCurrentEndpointV2) error) error {
			return func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) error { _ = fn(endpoint); return nil }
		}, &finalityanchorwitnessclientv2.FailureV2{Class: finalityanchorwitnessclientv2.FailureUnknownCommitV2, Phase: finalityanchorwitnessclientv2.PhaseRecoveryResolveV2}, ErrDispatchUnknownV2},
		{"wrapped callback error", func(endpoint ProtectedCurrentEndpointV2) func(context.Context, func(ProtectedCurrentEndpointV2) error) error {
			return func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) error {
				return fmt.Errorf("wrapped: %w", fn(endpoint))
			}
		}, &finalityanchorwitnessclientv2.FailureV2{Class: finalityanchorwitnessclientv2.FailureConflictV2, Phase: finalityanchorwitnessclientv2.PhaseMutationV2}, ErrDispatchUnknownV2},
		{"joined callback and source error", func(endpoint ProtectedCurrentEndpointV2) func(context.Context, func(ProtectedCurrentEndpointV2) error) error {
			return func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) error {
				return errors.Join(fn(endpoint), errors.New("source commit error"))
			}
		}, &finalityanchorwitnessclientv2.FailureV2{Class: finalityanchorwitnessclientv2.FailureConflictV2, Phase: finalityanchorwitnessclientv2.PhaseMutationV2}, ErrDispatchUnknownV2},
		{"exact unknown callback", func(endpoint ProtectedCurrentEndpointV2) func(context.Context, func(ProtectedCurrentEndpointV2) error) error {
			return func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) error { return fn(endpoint) }
		}, &finalityanchorwitnessclientv2.FailureV2{Class: finalityanchorwitnessclientv2.FailureUnknownCommitV2, Phase: finalityanchorwitnessclientv2.PhaseRecoveryResolveV2}, ErrDispatchUnknownV2},
		{"exact conflict callback", func(endpoint ProtectedCurrentEndpointV2) func(context.Context, func(ProtectedCurrentEndpointV2) error) error {
			return func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) error { return fn(endpoint) }
		}, &finalityanchorwitnessclientv2.FailureV2{Class: finalityanchorwitnessclientv2.FailureConflictV2, Phase: finalityanchorwitnessclientv2.PhaseMutationV2}, ErrDispatchConflictV2},
		{"exact gone callback", func(endpoint ProtectedCurrentEndpointV2) func(context.Context, func(ProtectedCurrentEndpointV2) error) error {
			return func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) error { return fn(endpoint) }
		}, &finalityanchorwitnessclientv2.FailureV2{Class: finalityanchorwitnessclientv2.FailureGoneV2, Phase: finalityanchorwitnessclientv2.PhaseMutationV2}, ErrDispatchGoneV2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
			source := &sourceFixtureV2{endpoint: fixture.endpoint, behavior: test.behavior(fixture.endpoint)}
			client := &fakeClientFixtureV2{
				result: wireResultV2{recordRaw: fixture.record.recordRaw, completion: finalityanchorwitnessclientv2.CompletionDirectV2},
				err:    test.clientErr,
			}
			dispatcher := dispatcherWithFakeClientV2(t, source, client, nil)
			observation, err := dispatcher.Dispatch(context.Background(), fixture.creation)
			if !errors.Is(err, test.want) {
				t.Fatalf("error=%v want=%v", err, test.want)
			}
			if _, observationErr := observation.CanonicalCopyV2(); observationErr == nil {
				t.Fatal("failure returned an observation")
			}
			permit, _ := fixture.creation.DispatchPermitV2()
			if consumeErr := permit.ConsumeV2(); !errors.Is(consumeErr, finalityanchorwitnessintentv2.ErrPermitSpentV2) {
				t.Fatalf("post-CAS failure did not spend permit: %v", consumeErr)
			}
		})
	}
}

func TestAsyncCallbackEscapeIsUnknownAndCannotMakeSecondWireV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	client := &fakeClientFixtureV2{
		result:  wireResultV2{recordRaw: fixture.record.recordRaw, completion: finalityanchorwitnessclientv2.CompletionDirectV2},
		entered: make(chan struct{}), release: make(chan struct{}),
	}
	callbackDone := make(chan error, 1)
	source := &sourceFixtureV2{endpoint: fixture.endpoint}
	source.behavior = func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) error {
		go func() { callbackDone <- fn(fixture.endpoint) }()
		<-client.entered
		return nil
	}
	dispatcher := dispatcherWithFakeClientV2(t, source, client, nil)
	dispatcher.afterGateClosed = func() { close(client.release) }
	done := make(chan error, 1)
	go func() {
		_, err := dispatcher.Dispatch(context.Background(), fixture.creation)
		done <- err
	}()
	if err := <-done; !errors.Is(err, ErrDispatchUnknownV2) {
		t.Fatalf("escaped callback error=%v", err)
	}
	<-callbackDone
	if client.calls != 1 {
		t.Fatalf("escaped callback client calls=%d", client.calls)
	}
}

type rawRoutingClientFixtureV2 struct {
	prepareCalls  int
	finalizeCalls int
	shutdownCalls int
	err           error
}

func (client *rawRoutingClientFixtureV2) Prepare(context.Context, []byte) (finalityanchorwitnessclientv2.ResultV2, error) {
	client.prepareCalls++
	return finalityanchorwitnessclientv2.ResultV2{}, client.err
}

func (client *rawRoutingClientFixtureV2) Finalize(context.Context, []byte) (finalityanchorwitnessclientv2.ResultV2, error) {
	client.finalizeCalls++
	return finalityanchorwitnessclientv2.ResultV2{}, client.err
}

func (client *rawRoutingClientFixtureV2) Shutdown(context.Context) error {
	client.shutdownCalls++
	return nil
}

func TestConcreteClientRoutesFinalizeExactlyOnceAndShutsDownV2(t *testing.T) {
	prepareSHA := digestTestV2([]byte("prepare-finalize-routing"))
	evidenceRaw, err := finalityanchorexactresultv2.CanonicalFinalizeEvidenceV2(
		finalityanchorexactresultv2.FinalizeEvidenceV2{
			Schema:                finalityanchorexactresultv2.FinalizeEvidenceSchemaV2,
			ExpectedPrepareSHA256: prepareSHA, PendingStateSHA256: digestTestV2([]byte("pending-routing")),
			NextEpoch: 8, NextFloorSHA256: digestTestV2([]byte("floor-routing")),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(finalityanchorexactresultv2.RequestV2{
		Schema: finalityanchorexactresultv2.RequestSchemaV2, RequestID: "request.routing.finalize",
		IdempotencyKey: "idem.routing.finalize", Operation: finalityanchorexactresultv2.OperationFinalize,
		StateNamespace: "floor.routing", PrincipalBindingSHA256: digestTestV2([]byte("principal-routing")),
		ExpectedStateSequence: 7, ExpectedCheckpointSHA256: digestTestV2([]byte("checkpoint-routing")),
		ExpectedPendingPrepareSHA256: prepareSHA,
		EvidenceSchema:               finalityanchorexactresultv2.FinalizeEvidenceSchemaV2,
		EvidenceSHA256:               digestTestV2(evidenceRaw), Evidence: evidenceRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := &rawRoutingClientFixtureV2{err: &finalityanchorwitnessclientv2.FailureV2{
		Class: finalityanchorwitnessclientv2.FailureConflictV2,
		Phase: finalityanchorwitnessclientv2.PhaseMutationV2,
	}}
	client := &concreteClientV2{client: raw}
	_, err = client.dispatch(context.Background(), finalityanchorexactresultv2.OperationFinalize, requestRaw)
	if finalityanchorwitnessclientv2.ClassOfV2(err) != finalityanchorwitnessclientv2.FailureConflictV2 ||
		raw.prepareCalls != 0 || raw.finalizeCalls != 1 || raw.shutdownCalls != 1 {
		t.Fatalf("error=%v prepare=%d finalize=%d shutdown=%d", err, raw.prepareCalls, raw.finalizeCalls, raw.shutdownCalls)
	}
}

func TestInsufficientCallbackLeaseMakesZeroWireAndBurnsPermitV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	source := &sourceFixtureV2{endpoint: fixture.endpoint}
	source.behavior = func(_ context.Context, fn func(ProtectedCurrentEndpointV2) error) error {
		time.Sleep(150 * time.Millisecond)
		return fn(fixture.endpoint)
	}
	client := &fakeClientFixtureV2{}
	dispatcher := dispatcherWithFakeClientV2(t, source, client, nil)
	dispatcher.dispatchBudget = MinimumCallbackBudgetV2 + 100*time.Millisecond
	if _, err := dispatcher.Dispatch(context.Background(), fixture.creation); !errors.Is(err, ErrDispatchTerminalV2) {
		t.Fatalf("insufficient lease error=%v", err)
	}
	if client.calls != 0 {
		t.Fatalf("insufficient lease made %d client calls", client.calls)
	}
	permit, _ := fixture.creation.DispatchPermitV2()
	if err := permit.ConsumeV2(); !errors.Is(err, finalityanchorwitnessintentv2.ErrPermitSpentV2) {
		t.Fatalf("insufficient lease did not spend permit: %v", err)
	}
}

func TestZeroCallbackFenceStoreSentinelsStayUnknownAfterOuterDeadlineV2(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"wrapped-commit-unknown", fmt.Errorf("wrapped: %w", ErrStoreCommitUnknownV2)},
		{"joined-fence-pending", errors.Join(errors.New("transport detail"), ErrStoreFencePendingV2)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
			source := &sourceFixtureV2{endpoint: fixture.endpoint}
			source.behavior = func(ctx context.Context, _ func(ProtectedCurrentEndpointV2) error) error {
				<-ctx.Done()
				return test.err
			}
			dispatcher := dispatcherWithFakeClientV2(t, source, &fakeClientFixtureV2{}, nil)
			dispatcher.dispatchBudget = 20 * time.Millisecond
			if _, err := dispatcher.Dispatch(context.Background(), fixture.creation); !errors.Is(err, ErrDispatchUnknownV2) {
				t.Fatalf("zero-callback fence error=%v", err)
			}
			if source.calls != 1 {
				t.Fatalf("source calls=%d", source.calls)
			}
		})
	}
}

func TestEndpointMismatchBurnsPermitBeforeClientV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	manifestFields, _ := fixture.manifest.FieldsV2()
	wrong, err := NewProtectedCurrentEndpointV2(ProtectedCurrentEndpointFieldsV2{
		CurrentPolicyRevision: 20, CurrentWitnessPolicySHA256: manifestFields.WitnessPolicySHA256,
		CurrentServerCAGeneration: 7, CurrentClientSPKIMappingGeneration: 9,
		EndpointManifest: fixture.manifest, CanonicalServerCABundleRaw: fixture.pki.caBundleRaw,
		ClientCertificate: fixture.pki.client,
	})
	if err != nil {
		t.Fatal(err)
	}
	source := &sourceFixtureV2{endpoint: wrong}
	client := &fakeClientFixtureV2{}
	dispatcher := dispatcherWithFakeClientV2(t, source, client, nil)
	if _, err = dispatcher.Dispatch(context.Background(), fixture.creation); !errors.Is(err, ErrDispatchTerminalV2) {
		t.Fatalf("error=%v", err)
	}
	if client.calls != 0 {
		t.Fatal("endpoint mismatch reached client")
	}
	if _, err = dispatcher.Dispatch(context.Background(), fixture.creation); !errors.Is(err, ErrDispatchPermitV2) {
		t.Fatalf("second error=%v", err)
	}
}

func TestConcurrentCreationCopiesReachOneSourceAndClientV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	source := &sourceFixtureV2{endpoint: fixture.endpoint}
	client := &fakeClientFixtureV2{result: wireResultV2{
		recordRaw: fixture.record.recordRaw, completion: finalityanchorwitnessclientv2.CompletionDirectV2,
	}}
	dispatcher := dispatcherWithFakeClientV2(t, source, client, nil)
	var successes atomic.Int32
	var group sync.WaitGroup
	for index := 0; index < 100; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := dispatcher.Dispatch(context.Background(), fixture.creation); err == nil {
				successes.Add(1)
			}
		}()
	}
	group.Wait()
	if successes.Load() != 1 || source.calls != 1 || client.calls != 1 {
		t.Fatalf("successes=%d source=%d client=%d", successes.Load(), source.calls, client.calls)
	}
}

func TestCallerCancelAfterConsumeIsDetachedAndShutdownOnlyWaitsV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	source := &sourceFixtureV2{endpoint: fixture.endpoint}
	client := &fakeClientFixtureV2{
		result:  wireResultV2{recordRaw: fixture.record.recordRaw, completion: finalityanchorwitnessclientv2.CompletionDirectV2},
		entered: make(chan struct{}), release: make(chan struct{}),
	}
	dispatcher := dispatcherWithFakeClientV2(t, source, client, nil)
	callerCtx, cancelCaller := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := dispatcher.Dispatch(callerCtx, fixture.creation)
		done <- err
	}()
	<-client.entered
	cancelCaller()
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancelShutdown()
	if err := dispatcher.Shutdown(shutdownCtx); !errors.Is(err, ErrCurrentEndpointV2) {
		t.Fatalf("short shutdown error=%v", err)
	}
	select {
	case err := <-done:
		t.Fatalf("caller cancellation ended detached dispatch: %v", err)
	default:
	}
	close(client.release)
	if err := <-done; err != nil {
		t.Fatalf("detached dispatch error=%v", err)
	}
	if err := dispatcher.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	second := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	permit, _ := second.creation.DispatchPermitV2()
	if _, err := dispatcher.Dispatch(context.Background(), second.creation); !errors.Is(err, ErrDispatchInvalidV2) {
		t.Fatalf("closed dispatcher error=%v", err)
	}
	if err := permit.ConsumeV2(); err != nil {
		t.Fatalf("closed admission spent permit: %v", err)
	}
}

func TestObservationIndependentlyRevalidatesExactRecordAssociationV2(t *testing.T) {
	fixture := newDispatchFixtureV2(t, "witness.test", "witness.test:443")
	intent, _ := fixture.creation.IntentV2()
	fields, _ := intent.FieldsV2()
	intentSHA, _ := intent.SHA256V2()
	observation, err := newDispatchObservationV2(fields, intentSHA, wireResultV2{
		recordRaw: fixture.record.recordRaw, completion: finalityanchorwitnessclientv2.CompletionRecoveredV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	observed, err := observation.FieldsV2()
	if err != nil || observed.Completion != string(finalityanchorwitnessclientv2.CompletionRecoveredV2) {
		t.Fatalf("fields=%+v err=%v", observed, err)
	}
	wrong := fields
	wrong.PrincipalID = "principal.changed"
	if _, err = newDispatchObservationV2(wrong, intentSHA, wireResultV2{
		recordRaw: fixture.record.recordRaw, completion: finalityanchorwitnessclientv2.CompletionDirectV2,
	}); !errors.Is(err, ErrObservationInvariantV2) {
		t.Fatalf("wrong principal error=%v", err)
	}
	wrong = fields
	wrong.CanonicalRequestRaw = append([]byte(nil), fields.CanonicalRequestRaw...)
	wrong.CanonicalRequestRaw[0] ^= 1
	if _, err = newDispatchObservationV2(wrong, intentSHA, wireResultV2{
		recordRaw: fixture.record.recordRaw, completion: finalityanchorwitnessclientv2.CompletionDirectV2,
	}); !errors.Is(err, ErrObservationInvariantV2) {
		t.Fatalf("wrong request error=%v", err)
	}
	if _, err = newDispatchObservationV2(fields, intentSHA, wireResultV2{
		recordRaw: []byte("{}"), completion: finalityanchorwitnessclientv2.CompletionDirectV2,
	}); !errors.Is(err, ErrObservationInvariantV2) {
		t.Fatalf("invalid record error=%v", err)
	}
	observation.binding.recordRaw[0] ^= 1
	if _, err = observation.FieldsV2(); !errors.Is(err, ErrObservationInvariantV2) {
		t.Fatalf("tampered observation error=%v", err)
	}
	if _, err = (DispatchObservationV2{}).CanonicalCopyV2(); !errors.Is(err, ErrObservationInvariantV2) {
		t.Fatalf("zero observation error=%v", err)
	}
}
