package finalityanchorwitnessadmissionv2

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

type memoryConsumptionResolverStoreV2 struct {
	barrier sync.Mutex
	stats   sync.Mutex

	locked           LockedConsumptionIntentV2
	stored           StoredConsumptionV2
	intentErr        error
	storedErr        error
	outerErr         error
	transactionCalls int
	callbackCalls    int
	intentLoads      int
	storedLoads      int
	active           int
	maximumActive    int
	attempted        chan struct{}
	firstEntered     chan struct{}
	releaseFirst     chan struct{}
	blockOnce        sync.Once
}

type memoryConsumptionResolverTxV2 struct {
	store *memoryConsumptionResolverStoreV2
}

func (store *memoryConsumptionResolverStoreV2) WithLinearizableConsumptionResolution(
	ctx context.Context,
	_ IntentHandleV2,
	_ finalityanchorexactledgerv2.KeyV2,
	fn func(ConsumptionResolutionTransactionV2) error,
) error {
	store.stats.Lock()
	store.transactionCalls++
	if store.attempted != nil {
		store.attempted <- struct{}{}
	}
	store.stats.Unlock()
	store.barrier.Lock()
	defer store.barrier.Unlock()
	store.stats.Lock()
	store.active++
	if store.active > store.maximumActive {
		store.maximumActive = store.active
	}
	store.stats.Unlock()
	defer func() {
		store.stats.Lock()
		store.active--
		store.stats.Unlock()
	}()
	if store.firstEntered != nil {
		blocked := false
		store.blockOnce.Do(func() {
			blocked = true
			close(store.firstEntered)
		})
		if blocked {
			select {
			case <-store.releaseFirst:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	store.stats.Lock()
	store.callbackCalls++
	store.stats.Unlock()
	if err := fn(&memoryConsumptionResolverTxV2{store: store}); err != nil {
		return err
	}
	return store.outerErr
}

func (tx *memoryConsumptionResolverTxV2) LoadExistingIntentAndEffectForUpdate(
	context.Context,
	IntentHandleV2,
) (LockedConsumptionIntentV2, error) {
	tx.store.intentLoads++
	if tx.store.intentErr != nil {
		return LockedConsumptionIntentV2{}, tx.store.intentErr
	}
	return tx.store.locked, nil
}

func (tx *memoryConsumptionResolverTxV2) LoadExactConsumptionForUpdate(
	context.Context,
	LockedConsumptionIntentV2,
) (StoredConsumptionV2, error) {
	tx.store.storedLoads++
	if tx.store.storedErr != nil {
		return StoredConsumptionV2{}, tx.store.storedErr
	}
	return tx.store.stored, nil
}

func (store *memoryConsumptionResolverStoreV2) countsV2() (int, int, int, int) {
	store.stats.Lock()
	defer store.stats.Unlock()
	return store.transactionCalls, store.callbackCalls, store.maximumActive, store.active
}

func TestConsumptionResolverStableResultsV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	handle, intent := mustIntentV2(
		t, "intent.resolver.prepare", "effect.resolver.prepare",
		fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2,
	)
	expected := mustExpectedConsumptionV2(t, fixture.prepareRecord)

	t.Run("clean resolve only returns pinned record", func(t *testing.T) {
		locked := mustLockedConsumptionIntentV2(t, intent, IntentPhaseResolveOnlyV2)
		store := &memoryConsumptionResolverStoreV2{locked: locked, storedErr: ErrConsumptionAbsentV2}
		resolver, err := NewConsumptionResolverV2(store)
		if err != nil {
			t.Fatal(err)
		}
		result := resolver.ResolveConsumption(context.Background(), handle, expected)
		if statusV2(t, result) != ResolutionRolledBackResolveOnlyV2 {
			t.Fatalf("status=%s", statusV2(t, result))
		}
		pinned, err := result.RecordForLocalAdmissionV2()
		if err != nil {
			t.Fatal(err)
		}
		pinnedRaw, _ := pinned.CanonicalCopyV2()
		wantRaw, _ := fixture.prepareRecord.CanonicalCopyV2()
		if !bytes.Equal(pinnedRaw, wantRaw) {
			t.Fatal("ROLLED_BACK did not return the Store-pinned exact Record")
		}
		if _, err = result.StoredOutcomeV2(); err == nil {
			t.Fatal("ROLLED_BACK exposed a consumed outcome")
		}
		if store.transactionCalls != 1 || store.intentLoads != 1 || store.storedLoads != 1 {
			t.Fatalf("calls tx=%d intent=%d stored=%d", store.transactionCalls, store.intentLoads, store.storedLoads)
		}
	})

	t.Run("exact consumed returns sealed durable outcome", func(t *testing.T) {
		admissionStore := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		engine, _ := NewEngineV2(admissionStore)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); err != nil {
			t.Fatal(err)
		}
		locked := mustLockedConsumptionIntentV2(t, intent, IntentPhaseResolveOnlyV2)
		stored := mustStoredConsumptionV2(t, admissionStore.lastAdmission, locked)
		store := &memoryConsumptionResolverStoreV2{locked: locked, stored: stored}
		resolver, _ := NewConsumptionResolverV2(store)
		result := resolver.ResolveConsumption(context.Background(), handle, expected)
		if statusV2(t, result) != ResolutionExactConsumedV2 {
			t.Fatalf("status=%s", statusV2(t, result))
		}
		outcome, err := result.StoredOutcomeV2()
		if err != nil {
			t.Fatal(err)
		}
		fields, err := outcome.FieldsV2()
		if err != nil || fields.IntentID != "intent.resolver.prepare" ||
			fields.EffectID != "effect.resolver.prepare" || fields.WitnessPolicyRevision != testPolicyRevisionV2 {
			t.Fatalf("stored fields=%+v err=%v", fields, err)
		}
		durableSHA, durableErr := outcome.DurableIntentSHA256V2()
		if durableErr != nil || durableSHA != fields.DurableIntentSHA256 || durableSHA == fields.IntentSHA256 {
			t.Fatalf("durable=%q intentSeal=%q err=%v", durableSHA, fields.IntentSHA256, durableErr)
		}
		payload, err := outcome.OutboxPayloadCopyV2()
		if err != nil || !bytes.Equal(payload, resolverOutboxPayloadV2(fields.IntentID, fields.RecordSHA256)) {
			t.Fatalf("outbox payload exact=%t err=%v", bytes.Equal(payload, resolverOutboxPayloadV2(fields.IntentID, fields.RecordSHA256)), err)
		}
		payload[0] ^= 1
		second, _ := outcome.OutboxPayloadCopyV2()
		if bytes.Equal(payload, second) {
			t.Fatal("StoredConsumption exposed mutable outbox payload")
		}
		if _, err = result.RecordForLocalAdmissionV2(); err == nil {
			t.Fatal("EXACT_CONSUMED exposed local Admit retry Record")
		}
	})

	t.Run("known rollback then one local Admit then exact consumed", func(t *testing.T) {
		sequenceHandle, sequenceIntent := mustIntentV2(
			t, "intent.resolver.sequence", "effect.resolver.sequence",
			fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2,
		)
		resolverStore := &memoryConsumptionResolverStoreV2{
			locked:    mustLockedConsumptionIntentV2(t, sequenceIntent, IntentPhaseResolveOnlyV2),
			storedErr: ErrConsumptionAbsentV2,
		}
		resolver, _ := NewConsumptionResolverV2(resolverStore)
		first := resolver.ResolveConsumption(
			context.Background(), sequenceHandle, mustExpectedConsumptionV2(t, fixture.prepareRecord),
		)
		if statusV2(t, first) != ResolutionRolledBackResolveOnlyV2 {
			t.Fatalf("first status=%s", statusV2(t, first))
		}
		pinned, err := first.RecordForLocalAdmissionV2()
		if err != nil {
			t.Fatal(err)
		}
		admissionStore := newMemoryAdmissionStoreV2(fixture, sequenceIntent, fixture.prepareState)
		engine, _ := NewEngineV2(admissionStore)
		if err = engine.Admit(context.Background(), sequenceHandle, pinned); err != nil {
			t.Fatal(err)
		}
		resolverStore.locked = mustLockedConsumptionIntentV2(t, sequenceIntent, IntentPhaseResolveOnlyV2)
		resolverStore.stored = mustStoredConsumptionV2(t, admissionStore.lastAdmission, resolverStore.locked)
		resolverStore.storedErr = nil
		second := resolver.ResolveConsumption(
			context.Background(), sequenceHandle, mustExpectedConsumptionV2(t, fixture.prepareRecord),
		)
		if statusV2(t, second) != ResolutionExactConsumedV2 || admissionStore.consumeCount != 1 {
			t.Fatalf("second status=%s consume=%d", statusV2(t, second), admissionStore.consumeCount)
		}
	})
}

func TestConsumptionResolverUnknownCommitUsesFreshContextV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	handle, intent := mustIntentV2(
		t, "intent.resolver.unknown", "effect.resolver.unknown",
		fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2,
	)
	original, cancelOriginal := context.WithCancel(context.Background())
	admissionStore := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
	admissionStore.commitUnknown = true
	engine, _ := NewEngineV2(admissionStore)
	if err := engine.Admit(original, handle, fixture.prepareRecord); ClassOfV2(err) != FailureUnknownCommitV2 {
		t.Fatalf("admission class=%s err=%v", ClassOfV2(err), err)
	}
	cancelOriginal()
	locked := mustLockedConsumptionIntentV2(t, intent, IntentPhaseResolveOnlyV2)
	stored := mustStoredConsumptionV2(t, admissionStore.lastAdmission, locked)
	resolverStore := &memoryConsumptionResolverStoreV2{locked: locked, stored: stored}
	resolver, _ := NewConsumptionResolverV2(resolverStore)
	fresh, cancelFresh := context.WithTimeout(context.Background(), time.Second)
	defer cancelFresh()
	result := resolver.ResolveConsumption(fresh, handle, mustExpectedConsumptionV2(t, fixture.prepareRecord))
	if statusV2(t, result) != ResolutionExactConsumedV2 {
		t.Fatalf("fresh resolution status=%s", statusV2(t, result))
	}
	if admissionStore.transactionCalls != 1 || resolverStore.transactionCalls != 1 {
		t.Fatal("unknown recovery retried Admit or resolver transaction")
	}

	rolledStore := &memoryConsumptionResolverStoreV2{
		locked:    mustLockedConsumptionIntentV2(t, intent, IntentPhaseResolveOnlyV2),
		storedErr: ErrConsumptionAbsentV2,
	}
	rolledResolver, _ := NewConsumptionResolverV2(rolledStore)
	rolled := rolledResolver.ResolveConsumption(context.Background(), handle, mustExpectedConsumptionV2(t, fixture.prepareRecord))
	if statusV2(t, rolled) != ResolutionRolledBackResolveOnlyV2 {
		t.Fatalf("known rollback status=%s", statusV2(t, rolled))
	}
}

func TestConsumptionResolverMissingPartialMismatchAndErrorsV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	handle, intent := mustIntentV2(
		t, "intent.resolver.conflict", "effect.resolver.conflict",
		fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2,
	)
	expected := mustExpectedConsumptionV2(t, fixture.prepareRecord)
	admissionStore := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
	engine, _ := NewEngineV2(admissionStore)
	if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); err != nil {
		t.Fatal(err)
	}
	consumed := mustLockedConsumptionIntentV2(t, intent, IntentPhaseConsumedV2)
	resolveOnly := mustLockedConsumptionIntentV2(t, intent, IntentPhaseResolveOnlyV2)
	stored := mustStoredConsumptionV2(t, admissionStore.lastAdmission, resolveOnly)
	wrongDurableFields := storedConsumptionFieldsV2(t, admissionStore.lastAdmission, resolveOnly)
	wrongDurableFields.DurableIntentSHA256 = sha256V2([]byte("different-base-durable-intent"))
	resealStoredConsumptionV2(t, &wrongDurableFields)
	wrongDurableStored, err := NewStoredConsumptionV2(wrongDurableFields)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		store     *memoryConsumptionResolverStoreV2
		expected  ExpectedConsumptionV2
		want      ConsumptionResolutionStatusV2
		wantLoads int
	}{
		{name: "missing intent", store: &memoryConsumptionResolverStoreV2{intentErr: ErrIntentNotFoundV2}, expected: expected, want: ResolutionConflictManualV2},
		{name: "partial consumed missing outcome", store: &memoryConsumptionResolverStoreV2{locked: consumed, storedErr: ErrConsumptionAbsentV2}, expected: expected, want: ResolutionConflictManualV2, wantLoads: 1},
		{name: "immutable resolve only with exact consumed rows", store: &memoryConsumptionResolverStoreV2{locked: resolveOnly, stored: stored}, expected: expected, want: ResolutionExactConsumedV2, wantLoads: 1},
		{name: "partial invariant", store: &memoryConsumptionResolverStoreV2{locked: resolveOnly, storedErr: ErrStoreInvariantV2}, expected: expected, want: ResolutionConflictManualV2, wantLoads: 1},
		{name: "wrapped absence is not proof", store: &memoryConsumptionResolverStoreV2{locked: resolveOnly, storedErr: errors.Join(ErrConsumptionAbsentV2, ErrStoreInvariantV2)}, expected: expected, want: ResolutionConflictManualV2, wantLoads: 1},
		{name: "joined absence unknown dominates", store: &memoryConsumptionResolverStoreV2{locked: resolveOnly, storedErr: errors.Join(ErrConsumptionAbsentV2, ErrCommitUnknownV2)}, expected: expected, want: ResolutionUnknownV2, wantLoads: 1},
		{name: "read unavailable", store: &memoryConsumptionResolverStoreV2{locked: consumed, storedErr: ErrPreCommitUnavailableV2}, expected: expected, want: ResolutionUnavailableV2, wantLoads: 1},
		{name: "read unknown", store: &memoryConsumptionResolverStoreV2{locked: consumed, storedErr: ErrConsumptionResolutionUnknownV2}, expected: expected, want: ResolutionUnknownV2, wantLoads: 1},
		{name: "synthetic consumed phase conflicts", store: &memoryConsumptionResolverStoreV2{locked: consumed, stored: stored}, expected: expected, want: ResolutionConflictManualV2, wantLoads: 1},
		{name: "outer unknown", store: &memoryConsumptionResolverStoreV2{locked: resolveOnly, stored: stored, outerErr: ErrCommitUnknownV2}, expected: expected, want: ResolutionUnknownV2, wantLoads: 1},
		{name: "wrong expected Record", store: &memoryConsumptionResolverStoreV2{locked: resolveOnly, stored: stored}, expected: mustExpectedConsumptionV2(t, fixture.finalizeRecord), want: ResolutionConflictManualV2},
		{name: "wrong base durable intent digest", store: &memoryConsumptionResolverStoreV2{locked: resolveOnly, stored: wrongDurableStored}, expected: expected, want: ResolutionConflictManualV2, wantLoads: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resolver, _ := NewConsumptionResolverV2(test.store)
			result := resolver.ResolveConsumption(context.Background(), handle, test.expected)
			if statusV2(t, result) != test.want {
				t.Fatalf("status=%s want=%s", statusV2(t, result), test.want)
			}
			if test.store.storedLoads != test.wantLoads {
				t.Fatalf("stored loads=%d want=%d", test.store.storedLoads, test.wantLoads)
			}
			if test.want != ResolutionExactConsumedV2 {
				if _, err := result.StoredOutcomeV2(); err == nil {
					t.Fatal("non-stable result exposed stored outcome")
				}
			}
		})
	}

	otherHandle, otherIntent := mustIntentV2(
		t, "intent.resolver.other", "effect.resolver.other",
		fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2,
	)
	_ = otherHandle
	mismatched := mustLockedConsumptionIntentV2(t, otherIntent, IntentPhaseResolveOnlyV2)
	store := &memoryConsumptionResolverStoreV2{locked: mismatched, stored: stored}
	resolver, _ := NewConsumptionResolverV2(store)
	if statusV2(t, resolver.ResolveConsumption(context.Background(), handle, expected)) != ResolutionConflictManualV2 {
		t.Fatal("different durable intent/effect was accepted")
	}
}

func TestStoredConsumptionTimeOutboxAndSealV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	handle, intent := mustIntentV2(
		t, "intent.resolver.seal", "effect.resolver.seal",
		fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2,
	)
	store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
	engine, _ := NewEngineV2(store)
	if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); err != nil {
		t.Fatal(err)
	}
	locked := mustLockedConsumptionIntentV2(t, intent, IntentPhaseResolveOnlyV2)
	base := storedConsumptionFieldsV2(t, store.lastAdmission, locked)

	equalLower := base
	equalLower.AdmittedAt = equalLower.VerifiedAt
	resealStoredConsumptionV2(t, &equalLower)
	if _, err := NewStoredConsumptionV2(equalLower); err != nil {
		t.Fatalf("VerifiedAt inclusive lower boundary rejected: %v", err)
	}

	mutations := map[string]func(*StoredConsumptionFieldsV2){
		"durable intent digest": func(value *StoredConsumptionFieldsV2) {
			value.DurableIntentSHA256 = testZeroDigestV2
		},
		"admitted before verified": func(value *StoredConsumptionFieldsV2) {
			verified, _ := time.Parse(timeLayoutV2, value.VerifiedAt)
			value.AdmittedAt = verified.Add(-time.Microsecond).Format(timeLayoutV2)
		},
		"admitted equal valid through": func(value *StoredConsumptionFieldsV2) { value.AdmittedAt = value.ValidThrough },
		"outbox policy":                func(value *StoredConsumptionFieldsV2) { value.OutboxPolicyRevision++ },
		"outbox effect":                func(value *StoredConsumptionFieldsV2) { value.OutboxEffectID = "effect.resolver.different" },
		"outbox payload":               func(value *StoredConsumptionFieldsV2) { value.OutboxPayloadRaw[0] ^= 1 },
		"record digest":                func(value *StoredConsumptionFieldsV2) { value.RecordSHA256 = testZeroDigestV2 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			value := cloneStoredConsumptionFieldsTestV2(base)
			mutate(&value)
			resealStoredConsumptionV2(t, &value)
			if _, err := NewStoredConsumptionV2(value); err == nil {
				t.Fatal("tampered durable consumption accepted")
			}
		})
	}

	badOutcome := cloneStoredConsumptionFieldsTestV2(base)
	badOutcome.OutcomeSHA256 = "baaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := NewStoredConsumptionV2(badOutcome); err == nil {
		t.Fatal("bad durable OutcomeSHA256 accepted")
	}
}

func TestConsumptionResolverCancellationAndBarrierV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	handle, intent := mustIntentV2(
		t, "intent.resolver.barrier", "effect.resolver.barrier",
		fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2,
	)
	locked := mustLockedConsumptionIntentV2(t, intent, IntentPhaseResolveOnlyV2)
	expected := mustExpectedConsumptionV2(t, fixture.prepareRecord)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	canceledStore := &memoryConsumptionResolverStoreV2{locked: locked, storedErr: ErrConsumptionAbsentV2}
	canceledResolver, _ := NewConsumptionResolverV2(canceledStore)
	result := canceledResolver.ResolveConsumption(canceled, handle, expected)
	if statusV2(t, result) != ResolutionUnavailableV2 || canceledStore.transactionCalls != 0 {
		t.Fatal("canceled context entered resolver transaction or returned stable fact")
	}

	attempted := make(chan struct{}, 2)
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	barrierStore := &memoryConsumptionResolverStoreV2{
		locked: locked, storedErr: ErrConsumptionAbsentV2,
		attempted: attempted, firstEntered: entered, releaseFirst: release,
	}
	resolver, _ := NewConsumptionResolverV2(barrierStore)
	results := make(chan ConsumptionResolutionV2, 2)
	go func() { results <- resolver.ResolveConsumption(context.Background(), handle, expected) }()
	<-attempted
	<-entered
	go func() { results <- resolver.ResolveConsumption(context.Background(), handle, expected) }()
	<-attempted
	transactions, callbacks, maximumActive, active := barrierStore.countsV2()
	if transactions != 2 || callbacks != 0 || maximumActive != 1 || active != 1 {
		t.Fatalf("before release tx=%d callbacks=%d max=%d active=%d", transactions, callbacks, maximumActive, active)
	}
	releaseOnce.Do(func() { close(release) })
	for index := 0; index < 2; index++ {
		if statusV2(t, <-results) != ResolutionRolledBackResolveOnlyV2 {
			t.Fatal("concurrent stable resolver changed result")
		}
	}
	transactions, callbacks, maximumActive, active = barrierStore.countsV2()
	if transactions != 2 || callbacks != 2 || maximumActive != 1 || active != 0 {
		t.Fatalf("after release tx=%d callbacks=%d max=%d active=%d", transactions, callbacks, maximumActive, active)
	}
}

func mustExpectedConsumptionV2(
	t *testing.T,
	record finalityanchorexactledgerv2.RecordV2,
) ExpectedConsumptionV2 {
	t.Helper()
	value, err := NewExpectedConsumptionV2(record)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func mustLockedConsumptionIntentV2(
	t *testing.T,
	intent ResolveOnlyIntentV2,
	phase string,
) LockedConsumptionIntentV2 {
	t.Helper()
	fields, requestRaw, err := intent.snapshotV2()
	if err != nil {
		t.Fatal(err)
	}
	record, err := intent.observedRecordV2()
	if err != nil {
		t.Fatal(err)
	}
	recordRaw, _ := record.CanonicalCopyV2()
	locked, err := NewLockedConsumptionIntentV2(LockedConsumptionIntentFieldsV2{
		IntentID: fields.IntentID, EffectID: fields.EffectID, PrincipalID: fields.PrincipalID,
		DurableIntentSHA256: fields.DurableIntentSHA256,
		StateNamespace:      fields.StateNamespace, Operation: fields.Operation, IdempotencyKey: fields.IdempotencyKey,
		CanonicalRequestRaw: requestRaw, MutationRequestSHA256: fields.MutationRequestSHA256,
		ObservedRecordRaw: recordRaw, ObservedRecordSHA256: fields.ObservedRecordSHA256, Phase: phase,
		WitnessEndpointPolicySHA256: fields.WitnessEndpointPolicySHA256,
		WitnessPolicyRevision:       fields.WitnessPolicyRevision,
	})
	if err != nil {
		t.Fatal(err)
	}
	return locked
}

func mustStoredConsumptionV2(
	t *testing.T,
	admission VerifiedAdmissionV2,
	locked LockedConsumptionIntentV2,
) StoredConsumptionV2 {
	t.Helper()
	fields := storedConsumptionFieldsV2(t, admission, locked)
	value, err := NewStoredConsumptionV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func storedConsumptionFieldsV2(
	t *testing.T,
	admission VerifiedAdmissionV2,
	locked LockedConsumptionIntentV2,
) StoredConsumptionFieldsV2 {
	t.Helper()
	intent, _, _, err := locked.snapshotV2()
	if err != nil {
		t.Fatal(err)
	}
	intentSHA, _ := locked.SHA256V2()
	record, _ := admission.RecordV2()
	recordRaw, _ := record.CanonicalCopyV2()
	recordDigest, _ := record.SHA256V2()
	before, _ := admission.BeforeStateV2()
	after, _ := admission.AfterStateV2()
	beforeRaw, _ := before.CanonicalCopyV2()
	afterRaw, _ := after.CanonicalCopyV2()
	beforeDigest, _ := before.SHA256V2()
	afterDigest, _ := after.SHA256V2()
	verifiedAt, _ := admission.VerifiedAtV2()
	validThrough, _ := admission.ValidThroughV2()
	admittedAt := verifiedAt.Add(time.Microsecond)
	outboxRaw := resolverOutboxPayloadV2(intent.IntentID, recordDigest)
	fields := StoredConsumptionFieldsV2{
		Schema: StoredConsumptionSchemaV2, IntentID: intent.IntentID, IntentSHA256: intentSHA,
		DurableIntentSHA256: intent.DurableIntentSHA256,
		EffectID:            intent.EffectID, PrincipalID: intent.PrincipalID, StateNamespace: intent.StateNamespace,
		Operation: intent.Operation, IdempotencyKey: intent.IdempotencyKey,
		MutationRequestSHA256:       intent.MutationRequestSHA256,
		WitnessEndpointPolicySHA256: intent.WitnessEndpointPolicySHA256,
		WitnessPolicyRevision:       intent.WitnessPolicyRevision,
		RecordRaw:                   recordRaw, RecordSHA256: recordDigest,
		BeforeStateRaw: beforeRaw, BeforeStateSHA256: beforeDigest,
		AfterStateRaw: afterRaw, AfterStateSHA256: afterDigest,
		OutboxID: "outbox." + intent.IntentID, OutboxIntentID: intent.IntentID, OutboxEffectID: intent.EffectID,
		OutboxRecordSHA256: recordDigest, OutboxPolicyRevision: intent.WitnessPolicyRevision,
		OutboxBeforeStateSHA256: beforeDigest, OutboxAfterStateSHA256: afterDigest,
		OutboxPayloadRaw: outboxRaw, OutboxPayloadSHA256: sha256V2(outboxRaw),
		VerifiedAt: verifiedAt.Format(timeLayoutV2), ValidThrough: validThrough.Format(timeLayoutV2),
		AdmittedAt: admittedAt.Format(timeLayoutV2),
	}
	resealStoredConsumptionV2(t, &fields)
	return fields
}

func resealStoredConsumptionV2(t *testing.T, fields *StoredConsumptionFieldsV2) {
	t.Helper()
	fields.OutcomeSHA256 = ""
	digest, err := StoredConsumptionOutcomeSHA256V2(*fields)
	if err != nil {
		t.Fatal(err)
	}
	fields.OutcomeSHA256 = digest
}

func resolverOutboxPayloadV2(intentID, recordSHA string) []byte {
	return []byte("w2cpay-outbox-v2:" + intentID + ":" + recordSHA)
}

func cloneStoredConsumptionFieldsTestV2(value StoredConsumptionFieldsV2) StoredConsumptionFieldsV2 {
	value.RecordRaw = cloneBytesV2(value.RecordRaw)
	value.BeforeStateRaw = cloneBytesV2(value.BeforeStateRaw)
	value.AfterStateRaw = cloneBytesV2(value.AfterStateRaw)
	value.OutboxPayloadRaw = cloneBytesV2(value.OutboxPayloadRaw)
	return value
}

func statusV2(t *testing.T, value ConsumptionResolutionV2) ConsumptionResolutionStatusV2 {
	t.Helper()
	status, err := value.StatusV2()
	if err != nil {
		t.Fatal(err)
	}
	return status
}

var _ ConsumptionResolverStoreV2 = (*memoryConsumptionResolverStoreV2)(nil)
var _ ConsumptionResolutionTransactionV2 = (*memoryConsumptionResolverTxV2)(nil)
