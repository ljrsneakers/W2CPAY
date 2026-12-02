package finalityanchorwitnessadmissionv2

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
)

type memoryAdmissionStoreV2 struct {
	mu               sync.Mutex
	intent           ResolveOnlyIntentV2
	policy           ProtectedPolicyV2
	state            finalityanchorexactledgerv2.StateV2
	startNow         time.Time
	completionNow    time.Time
	consumeNow       time.Time
	consumerErr      error
	intentErr        error
	policyErr        error
	stateErr         error
	clockErr         error
	commitUnknown    bool
	transactionCalls int
	intentLoads      int
	policyLoads      int
	stateLoads       int
	clockCalls       int
	consumeAttempts  int
	consumeCount     int
	committed        bool
	admittedAt       time.Time
	policyRevision   uint64
	consumedIntentID string
	outboxEffectID   string
	lastAdmission    VerifiedAdmissionV2
	consumedIntents  map[string]string
	consumedEffects  map[string]consumedEffectOwnerV2
}

type consumedEffectOwnerV2 struct {
	intentID    string
	principalID string
}

type memoryAdmissionTxV2 struct {
	store          *memoryAdmissionStoreV2
	state          finalityanchorexactledgerv2.StateV2
	clockCalls     int
	consumed       bool
	admittedAt     time.Time
	policyRevision uint64
	intentID       string
	effectID       string
	admission      VerifiedAdmissionV2
}

func (store *memoryAdmissionStoreV2) WithLinearizableAdmissionTransaction(
	_ context.Context,
	handle IntentHandleV2,
	_ finalityanchorexactledgerv2.KeyV2,
	fn func(TransactionV2) error,
) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.transactionCalls++
	if _, err := handle.IntentIDV2(); err != nil {
		return ErrStoreInvariantV2
	}
	tx := &memoryAdmissionTxV2{store: store, state: store.state}
	if err := fn(tx); err != nil {
		store.clockCalls += tx.clockCalls
		return err
	}
	if !tx.consumed {
		store.clockCalls += tx.clockCalls
		return ErrStoreInvariantV2
	}
	intentFields, _, intentErr := tx.admission.binding.intent.snapshotV2()
	if intentErr != nil {
		store.clockCalls += tx.clockCalls
		return ErrStoreInvariantV2
	}
	store.clockCalls += tx.clockCalls
	store.state = tx.state
	store.consumeCount++
	store.committed = true
	store.admittedAt = tx.admittedAt
	store.policyRevision = tx.policyRevision
	store.consumedIntentID = tx.intentID
	store.outboxEffectID = tx.effectID
	store.lastAdmission = tx.admission
	if store.consumedIntents == nil {
		store.consumedIntents = map[string]string{}
	}
	if store.consumedEffects == nil {
		store.consumedEffects = map[string]consumedEffectOwnerV2{}
	}
	record, _ := tx.admission.RecordV2()
	recordDigest, _ := record.SHA256V2()
	store.consumedIntents[tx.intentID] = recordDigest
	store.consumedEffects[tx.effectID] = consumedEffectOwnerV2{
		intentID: tx.intentID, principalID: intentFields.PrincipalID,
	}
	if store.commitUnknown {
		return ErrCommitUnknownV2
	}
	return nil
}

func (tx *memoryAdmissionTxV2) LoadResolveOnlyIntentForUpdate(
	_ context.Context,
	handle IntentHandleV2,
) (ResolveOnlyIntentV2, error) {
	tx.store.intentLoads++
	if tx.store.intentErr != nil {
		return ResolveOnlyIntentV2{}, tx.store.intentErr
	}
	want, err := handle.IntentIDV2()
	fields, _, intentErr := tx.store.intent.snapshotV2()
	if err != nil || intentErr != nil || fields.IntentID != want {
		return ResolveOnlyIntentV2{}, ErrStoreInvariantV2
	}
	if _, consumed := tx.store.consumedIntents[fields.IntentID]; consumed {
		return ResolveOnlyIntentV2{}, ErrIntentAlreadyConsumedV2
	}
	return tx.store.intent, nil
}

func (tx *memoryAdmissionTxV2) LoadProtectedPolicyForAdmission(context.Context) (ProtectedPolicyV2, error) {
	tx.store.policyLoads++
	if tx.store.policyErr != nil {
		return ProtectedPolicyV2{}, tx.store.policyErr
	}
	return tx.store.policy, nil
}

func (tx *memoryAdmissionTxV2) LoadCurrentStateForUpdate(
	_ context.Context,
	namespace string,
) (finalityanchorexactledgerv2.StateV2, error) {
	tx.store.stateLoads++
	if tx.store.stateErr != nil {
		return finalityanchorexactledgerv2.StateV2{}, tx.store.stateErr
	}
	fields, err := tx.state.FieldsV2()
	if err != nil || fields.StateNamespace != namespace {
		return finalityanchorexactledgerv2.StateV2{}, ErrStoreInvariantV2
	}
	return tx.state, nil
}

func (tx *memoryAdmissionTxV2) ProtectedNow(context.Context) (time.Time, error) {
	tx.clockCalls++
	if tx.store.clockErr != nil {
		return time.Time{}, tx.store.clockErr
	}
	if tx.clockCalls == 1 {
		return tx.store.startNow, nil
	}
	if tx.clockCalls == 2 {
		return tx.store.completionNow, nil
	}
	return time.Time{}, ErrStoreInvariantV2
}

func (tx *memoryAdmissionTxV2) ConsumeVerified(_ context.Context, admission VerifiedAdmissionV2) error {
	tx.store.consumeAttempts++
	if tx.store.consumerErr != nil {
		return tx.store.consumerErr
	}
	validThrough, err := admission.ValidThroughV2()
	verifiedAt, verifiedErr := admission.VerifiedAtV2()
	revision, revisionErr := admission.PolicyRevisionV2()
	intentID, intentErr := admission.IntentIDV2()
	effectID, effectErr := admission.EffectIDV2()
	durableIntentSHA, durableIntentErr := admission.DurableIntentSHA256V2()
	lockedIntentSHA, lockedIntentErr := admission.LockedConsumptionIntentSHA256V2()
	protectedIntent, protectedRequestRaw, protectedIntentErr := tx.store.intent.snapshotV2()
	protectedRecord, protectedRecordErr := tx.store.intent.observedRecordV2()
	protectedRecordRaw, protectedRecordRawErr := protectedRecord.CanonicalCopyV2()
	expectedLockedIntent, expectedLockedIntentErr := NewLockedConsumptionIntentV2(LockedConsumptionIntentFieldsV2{
		IntentID: protectedIntent.IntentID, DurableIntentSHA256: protectedIntent.DurableIntentSHA256,
		EffectID: protectedIntent.EffectID, PrincipalID: protectedIntent.PrincipalID,
		StateNamespace: protectedIntent.StateNamespace, Operation: protectedIntent.Operation,
		IdempotencyKey: protectedIntent.IdempotencyKey, CanonicalRequestRaw: protectedRequestRaw,
		MutationRequestSHA256: protectedIntent.MutationRequestSHA256,
		ObservedRecordRaw:     protectedRecordRaw, ObservedRecordSHA256: protectedIntent.ObservedRecordSHA256,
		Phase: protectedIntent.Phase, WitnessEndpointPolicySHA256: protectedIntent.WitnessEndpointPolicySHA256,
		WitnessPolicyRevision: protectedIntent.WitnessPolicyRevision,
	})
	expectedLockedIntentSHA, expectedLockedIntentSHAErr := expectedLockedIntent.SHA256V2()
	before, beforeErr := admission.BeforeStateV2()
	after, afterErr := admission.AfterStateV2()
	if err != nil || verifiedErr != nil || revisionErr != nil || intentErr != nil || effectErr != nil ||
		durableIntentErr != nil || lockedIntentErr != nil || expectedLockedIntentErr != nil ||
		expectedLockedIntentSHAErr != nil || protectedIntentErr != nil || protectedRecordErr != nil || protectedRecordRawErr != nil ||
		!constantStringV2(durableIntentSHA, protectedIntent.DurableIntentSHA256) || beforeErr != nil || afterErr != nil {
		return ErrStoreInvariantV2
	}
	if !constantStringV2(lockedIntentSHA, expectedLockedIntentSHA) || constantStringV2(lockedIntentSHA, durableIntentSHA) {
		return ErrStoreInvariantV2
	}
	// This is the candidate's protected consume-authorization STOP: consumeNow models a
	// fresh database clock read performed inside this method, not an Engine or
	// caller parameter. The comparison is strictly end-exclusive.
	if tx.store.consumeNow.Before(verifiedAt) {
		return ErrConsumeClockRollbackV2
	}
	if !tx.store.consumeNow.Before(validThrough) {
		return ErrAdmissionWindowExpiredV2
	}
	if _, consumed := tx.store.consumedIntents[intentID]; consumed {
		return ErrIntentAlreadyConsumedV2
	}
	if _, consumed := tx.store.consumedEffects[effectID]; consumed {
		return ErrEffectAlreadyConsumedV2
	}
	if !sameStateTestV2(before, tx.state) {
		return ErrStateCASConflictV2
	}
	tx.state = after
	tx.consumed = true
	tx.admittedAt = tx.store.consumeNow
	tx.policyRevision = revision
	tx.intentID = intentID
	tx.effectID = effectID
	tx.admission = admission
	return nil
}

func TestAdmissionPrepareAndFinalizeAtomicConsumerV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	for _, test := range []struct {
		name       string
		intentID   string
		effectID   string
		requestRaw []byte
		record     finalityanchorexactledgerv2.RecordV2
		before     finalityanchorexactledgerv2.StateV2
		after      finalityanchorexactledgerv2.StateV2
		artifact   []byte
	}{
		{name: "prepare", intentID: "intent.admission.prepare", effectID: "effect.admission.prepare", requestRaw: fixture.prepareRequestRaw, record: fixture.prepareRecord, before: fixture.prepareState, after: fixture.preparedState, artifact: fixture.prepareArtifact},
		{name: "finalize", intentID: "intent.admission.finalize", effectID: "effect.admission.finalize", requestRaw: fixture.finalizeRequestRaw, record: fixture.finalizeRecord, before: fixture.preparedState, after: fixture.finalState, artifact: fixture.finalArtifact},
	} {
		t.Run(test.name, func(t *testing.T) {
			handle, intent := mustIntentV2(t, test.intentID, test.effectID, test.requestRaw, test.record, testPolicyRevisionV2)
			store := newMemoryAdmissionStoreV2(fixture, intent, test.before)
			engine, err := NewEngineV2(store)
			if err != nil {
				t.Fatal(err)
			}
			if err = engine.Admit(context.Background(), handle, test.record); err != nil {
				t.Fatal(err)
			}
			if store.transactionCalls != 1 || store.intentLoads != 1 || store.policyLoads != 1 ||
				store.stateLoads != 1 || store.clockCalls != 2 || store.consumeAttempts != 1 ||
				store.consumeCount != 1 || !store.committed {
				t.Fatalf("lifecycle tx=%d intent=%d policy=%d state=%d clock=%d attempts=%d consumed=%d committed=%t",
					store.transactionCalls, store.intentLoads, store.policyLoads, store.stateLoads,
					store.clockCalls, store.consumeAttempts, store.consumeCount, store.committed)
			}
			if !sameStateTestV2(store.state, test.after) || store.admittedAt != store.consumeNow ||
				store.policyRevision != testPolicyRevisionV2 || store.consumedIntentID != test.intentID ||
				store.outboxEffectID != test.effectID {
				t.Fatal("intent, policy revision, admitted_at, outbox, or local state was not atomically committed")
			}
			artifact, accessErr := store.lastAdmission.ArtifactCopyV2()
			if accessErr != nil || !bytes.Equal(artifact, test.artifact) {
				t.Fatalf("consumer artifact: equal=%t err=%v", bytes.Equal(artifact, test.artifact), accessErr)
			}
			artifact[0] ^= 1
			second, _ := store.lastAdmission.ArtifactCopyV2()
			if !bytes.Equal(second, test.artifact) {
				t.Fatal("VerifiedAdmission exposed mutable artifact")
			}
		})
	}
}

func TestAdmissionConsumeAuthorizationStopAndFinalVerificationV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	handle, intent := mustIntentV2(t, "intent.commit.stop", "effect.commit.stop", fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2)

	t.Run("consumer exact boundary", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		store.startNow = fixture.validThrough.Add(-2 * time.Microsecond)
		store.completionNow = fixture.validThrough.Add(-time.Microsecond)
		store.consumeNow = fixture.validThrough
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureTimeV2 {
			t.Fatalf("exact commit boundary class=%s err=%v", ClassOfV2(err), err)
		}
		if store.consumeAttempts != 1 || store.consumeCount != 0 || store.committed ||
			!sameStateTestV2(store.state, fixture.prepareState) {
			t.Fatal("expired consume authorization window left partial intent/state/outbox effects")
		}
	})

	t.Run("consumer one microsecond after boundary", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		store.startNow = fixture.validThrough.Add(-3 * time.Microsecond)
		store.completionNow = fixture.validThrough.Add(-2 * time.Microsecond)
		store.consumeNow = fixture.validThrough.Add(time.Microsecond)
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureTimeV2 {
			t.Fatalf("post-boundary class=%s err=%v", ClassOfV2(err), err)
		}
		if store.consumeAttempts != 1 || store.committed {
			t.Fatal("post-boundary consume committed")
		}
	})

	t.Run("consumer clock before verified_at", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		store.consumeNow = store.completionNow.Add(-time.Microsecond)
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureTimeV2 {
			t.Fatalf("consume rollback class=%s err=%v", ClassOfV2(err), err)
		}
		if store.consumeAttempts != 1 || store.committed {
			t.Fatal("consume clock rollback committed")
		}
	})

	t.Run("consumer clock equal verified_at", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		store.consumeNow = store.completionNow
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); err != nil {
			t.Fatalf("verified_at inclusive lower bound: %v", err)
		}
		if !store.committed || store.admittedAt != store.completionNow {
			t.Fatal("inclusive verified_at authorization point not recorded")
		}
	})

	t.Run("expiry between first and final verification", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		store.startNow = fixture.validThrough.Add(-time.Microsecond)
		store.completionNow = fixture.validThrough
		store.consumeNow = fixture.validThrough
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureTimeV2 {
			t.Fatalf("final verification class=%s err=%v", ClassOfV2(err), err)
		}
		if store.consumeAttempts != 0 || store.consumeCount != 0 || store.committed {
			t.Fatal("consumer ran after final verification crossed ValidThrough")
		}
	})

	t.Run("clock rollback", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		store.completionNow = store.startNow.Add(-time.Microsecond)
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureTimeV2 {
			t.Fatalf("rollback class=%s err=%v", ClassOfV2(err), err)
		}
		if store.consumeAttempts != 0 {
			t.Fatal("consumer ran after authoritative clock rollback")
		}
	})
}

func TestAdmissionIntentPolicyStateAndUnknownCommitV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	handle, intent := mustIntentV2(t, "intent.binding.prepare", "effect.binding.prepare", fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2)

	t.Run("different protected request", func(t *testing.T) {
		_, wrongIntent := mustIntentV2(t, "intent.binding.prepare", "effect.binding.prepare", fixture.finalizeRequestRaw, fixture.finalizeRecord, testPolicyRevisionV2)
		store := newMemoryAdmissionStoreV2(fixture, wrongIntent, fixture.prepareState)
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureIntentV2 {
			t.Fatalf("intent class=%s err=%v", ClassOfV2(err), err)
		}
		if store.policyLoads != 0 || store.consumeAttempts != 0 {
			t.Fatal("mismatched intent reached policy or consumer")
		}
	})

	t.Run("observed Record pin tamper", func(t *testing.T) {
		broken := intent
		binding := *intent.binding
		binding.record = fixture.finalizeRecord
		broken.binding = &binding
		store := newMemoryAdmissionStoreV2(fixture, broken, fixture.prepareState)
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureInternalV2 {
			t.Fatalf("observed Record pin class=%s err=%v", ClassOfV2(err), err)
		}
		if store.policyLoads != 0 || store.consumeAttempts != 0 {
			t.Fatal("tampered observed Record pin reached policy or consumer")
		}
	})

	t.Run("intent policy revision pin", func(t *testing.T) {
		wrongHandle, wrongIntent := mustIntentV2(t, "intent.revision.prepare", "effect.revision.prepare", fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2+1)
		store := newMemoryAdmissionStoreV2(fixture, wrongIntent, fixture.prepareState)
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), wrongHandle, fixture.prepareRecord); ClassOfV2(err) != FailureBindingV2 {
			t.Fatalf("revision class=%s err=%v", ClassOfV2(err), err)
		}
		if store.stateLoads != 0 || store.consumeAttempts != 0 {
			t.Fatal("stale/future intent policy pin reached state or consumer")
		}
	})

	t.Run("current state mismatch", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.preparedState)
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureBindingV2 {
			t.Fatalf("state class=%s err=%v", ClassOfV2(err), err)
		}
		if store.consumeAttempts != 0 {
			t.Fatal("stale Record reached consumer")
		}
	})

	t.Run("current authorization generation", func(t *testing.T) {
		fields, trustRaw, _ := fixture.policy.snapshotV2()
		fields.CurrentAuthorizationGeneration++
		fields.TrustRaw = trustRaw
		policy, err := NewProtectedPolicyV2(fields)
		if err != nil {
			t.Fatal(err)
		}
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		store.policy = policy
		engine, _ := NewEngineV2(store)
		if err = engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureVerificationV2 {
			t.Fatalf("authorization class=%s err=%v", ClassOfV2(err), err)
		}
		if store.consumeAttempts != 0 {
			t.Fatal("old authorization generation reached consumer")
		}
	})

	t.Run("commit unknown never retries", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		store.commitUnknown = true
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureUnknownCommitV2 {
			t.Fatalf("unknown class=%s err=%v", ClassOfV2(err), err)
		}
		if store.transactionCalls != 1 || store.consumeAttempts != 1 || store.consumeCount != 1 || !store.committed {
			t.Fatal("commit-unknown path retried or lost possible committed state")
		}
	})
}

func TestAdmissionIntentReplayConcurrencyAndEffectUniquenessV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	handle, intent := mustIntentV2(t, "intent.once.prepare", "effect.once.shared", fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2)

	t.Run("sequential same intent", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); err != nil {
			t.Fatal(err)
		}
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureIntentV2 {
			t.Fatalf("second intent class=%s err=%v", ClassOfV2(err), err)
		}
		if store.consumeCount != 1 || store.consumeAttempts != 1 || len(store.consumedIntents) != 1 || len(store.consumedEffects) != 1 {
			t.Fatal("same intent produced a second consumer/outbox effect")
		}
	})

	t.Run("concurrent same intent", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		engine, _ := NewEngineV2(store)
		results := make(chan error, 2)
		var wait sync.WaitGroup
		wait.Add(2)
		for index := 0; index < 2; index++ {
			go func() {
				defer wait.Done()
				results <- engine.Admit(context.Background(), handle, fixture.prepareRecord)
			}()
		}
		wait.Wait()
		close(results)
		successes, rejected := 0, 0
		for err := range results {
			if err == nil {
				successes++
			} else if ClassOfV2(err) == FailureIntentV2 {
				rejected++
			} else {
				t.Fatalf("unexpected concurrent result: %v", err)
			}
		}
		if successes != 1 || rejected != 1 || store.consumeCount != 1 || len(store.consumedEffects) != 1 {
			t.Fatalf("success=%d rejected=%d consumed=%d effects=%d", successes, rejected, store.consumeCount, len(store.consumedEffects))
		}
	})

	t.Run("different intent duplicate effect", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); err != nil {
			t.Fatal(err)
		}
		finalHandle, finalIntent := mustIntentV2(
			t, "intent.once.finalize", "effect.once.shared", fixture.finalizeRequestRaw, fixture.finalizeRecord, testPolicyRevisionV2,
		)
		store.intent = finalIntent
		store.startNow = fixture.now
		store.completionNow = fixture.now.Add(time.Microsecond)
		store.consumeNow = fixture.now.Add(2 * time.Microsecond)
		if err := engine.Admit(context.Background(), finalHandle, fixture.finalizeRecord); ClassOfV2(err) != FailureIntentV2 {
			t.Fatalf("duplicate effect class=%s err=%v", ClassOfV2(err), err)
		}
		if store.consumeCount != 1 || store.consumeAttempts != 2 || len(store.consumedEffects) != 1 ||
			!sameStateTestV2(store.state, fixture.preparedState) {
			t.Fatal("duplicate EffectID produced a second state/outbox effect")
		}
	})

	t.Run("principal rotation cannot reopen global effect", func(t *testing.T) {
		store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
		// Model a durable effect tombstone written under a different, now-rotated
		// Witness principal. The key is global EffectID, not (principal, EffectID).
		store.consumedEffects = map[string]consumedEffectOwnerV2{
			"effect.once.shared": {
				intentID:    "intent.consumed.before-principal-rotation",
				principalID: "service.payment.before-spki-rotation",
			},
		}
		if store.consumedEffects["effect.once.shared"].principalID == testPrincipalV2 {
			t.Fatal("test must model a distinct pre-rotation principal")
		}
		engine, _ := NewEngineV2(store)
		if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureIntentV2 {
			t.Fatalf("cross-principal duplicate effect class=%s err=%v", ClassOfV2(err), err)
		}
		if store.consumeCount != 0 || store.consumeAttempts != 1 || len(store.consumedEffects) != 1 ||
			!sameStateTestV2(store.state, fixture.prepareState) {
			t.Fatal("principal rotation reopened a globally consumed EffectID")
		}
	})
}

func TestAdmissionStoreErrorClassificationV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	handle, intent := mustIntentV2(t, "intent.errors.prepare", "effect.errors.prepare", fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2)
	tests := []struct {
		name      string
		configure func(*memoryAdmissionStoreV2)
		want      FailureClassV2
	}{
		{name: "intent missing", configure: func(store *memoryAdmissionStoreV2) { store.intentErr = ErrIntentNotFoundV2 }, want: FailureIntentV2},
		{name: "intent unavailable", configure: func(store *memoryAdmissionStoreV2) { store.intentErr = ErrPreCommitUnavailableV2 }, want: FailureUnavailableV2},
		{name: "intent invariant", configure: func(store *memoryAdmissionStoreV2) { store.intentErr = ErrStoreInvariantV2 }, want: FailureInternalV2},
		{name: "policy unavailable", configure: func(store *memoryAdmissionStoreV2) { store.policyErr = context.DeadlineExceeded }, want: FailureUnavailableV2},
		{name: "policy invariant", configure: func(store *memoryAdmissionStoreV2) { store.policyErr = ErrStoreInvariantV2 }, want: FailureInternalV2},
		{name: "state unavailable", configure: func(store *memoryAdmissionStoreV2) { store.stateErr = ErrPreCommitUnavailableV2 }, want: FailureUnavailableV2},
		{name: "state invariant", configure: func(store *memoryAdmissionStoreV2) { store.stateErr = ErrStoreInvariantV2 }, want: FailureInternalV2},
		{name: "clock unavailable", configure: func(store *memoryAdmissionStoreV2) { store.clockErr = context.Canceled }, want: FailureUnavailableV2},
		{name: "clock invariant", configure: func(store *memoryAdmissionStoreV2) { store.clockErr = ErrStoreInvariantV2 }, want: FailureInternalV2},
		{name: "consumer unavailable", configure: func(store *memoryAdmissionStoreV2) { store.consumerErr = ErrPreCommitUnavailableV2 }, want: FailureUnavailableV2},
		{name: "consumer invariant", configure: func(store *memoryAdmissionStoreV2) { store.consumerErr = ErrStoreInvariantV2 }, want: FailureInternalV2},
		{name: "consumer reject", configure: func(store *memoryAdmissionStoreV2) { store.consumerErr = ErrConsumerRejectedV2 }, want: FailureConsumerV2},
		{name: "consumer unknown", configure: func(store *memoryAdmissionStoreV2) { store.consumerErr = ErrCommitUnknownV2 }, want: FailureUnknownCommitV2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
			test.configure(store)
			engine, _ := NewEngineV2(store)
			if err := engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != test.want {
				t.Fatalf("class=%s want=%s err=%v", ClassOfV2(err), test.want, err)
			}
			if store.transactionCalls != 1 || store.consumeCount != 0 || len(store.consumedIntents) != 0 ||
				len(store.consumedEffects) != 0 || !sameStateTestV2(store.state, fixture.prepareState) {
				t.Fatal("classified failure cleared intent or committed local consumer state")
			}
		})
	}
	joined := errors.Join(failV2(FailureIntentV2), ErrCommitUnknownV2)
	if err := classifyStoreErrorV2(joined, FailureInternalV2); ClassOfV2(err) != FailureUnknownCommitV2 {
		t.Fatalf("joined commit unknown lost priority: class=%s err=%v", ClassOfV2(err), err)
	}
}

func TestEndpointPolicyDigestBitMismatchStopsBeforeStateV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	handle, intent := mustIntentV2(t, "intent.endpoint.prepare", "effect.endpoint.prepare", fixture.prepareRequestRaw, fixture.prepareRecord, testPolicyRevisionV2)
	fields, trustRaw, _ := fixture.policy.snapshotV2()
	fields.WitnessEndpointPolicySHA256 = "baaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fields.CurrentPolicyRevision++
	fields.TrustRaw = trustRaw
	policy, err := NewProtectedPolicyV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	store := newMemoryAdmissionStoreV2(fixture, intent, fixture.prepareState)
	store.policy = policy
	engine, _ := NewEngineV2(store)
	if err = engine.Admit(context.Background(), handle, fixture.prepareRecord); ClassOfV2(err) != FailureBindingV2 {
		t.Fatalf("endpoint digest class=%s err=%v", ClassOfV2(err), err)
	}
	if store.stateLoads != 0 || store.consumeAttempts != 0 {
		t.Fatal("endpoint policy digest mismatch reached state or consumer")
	}
}

func TestIntentAndPolicyConstructorsFailClosedV2(t *testing.T) {
	fixture := newAdmissionFixtureV2(t)
	request, _ := finalityanchorexactresultv2.ParseCanonicalRequestV2(fixture.prepareRequestRaw)
	digest, _ := finalityanchorexactresultv2.MutationRequestSHA256(fixture.prepareRequestRaw)
	recordRaw, _ := fixture.prepareRecord.CanonicalCopyV2()
	recordDigest, _ := fixture.prepareRecord.SHA256V2()
	base := ResolveOnlyIntentFieldsV2{
		IntentID: "intent.constructor.prepare", EffectID: "effect.constructor.prepare",
		DurableIntentSHA256: sha256V2([]byte("durable-intent.constructor.prepare")),
		PrincipalID:         testPrincipalV2, StateNamespace: request.StateNamespace,
		Operation: request.Operation, IdempotencyKey: request.IdempotencyKey,
		CanonicalRequestRaw: fixture.prepareRequestRaw, MutationRequestSHA256: digest,
		ObservedRecordRaw: recordRaw, ObservedRecordSHA256: recordDigest,
		Phase: IntentPhaseResolveOnlyV2, WitnessEndpointPolicySHA256: testWitnessEndpointPolicyV2,
		WitnessPolicyRevision: testPolicyRevisionV2,
	}
	for name, mutate := range map[string]func(*ResolveOnlyIntentFieldsV2){
		"durable intent digest":  func(value *ResolveOnlyIntentFieldsV2) { value.DurableIntentSHA256 = testZeroDigestV2 },
		"phase":                  func(value *ResolveOnlyIntentFieldsV2) { value.Phase = "MUTATE" },
		"effect":                 func(value *ResolveOnlyIntentFieldsV2) { value.EffectID = "" },
		"digest":                 func(value *ResolveOnlyIntentFieldsV2) { value.MutationRequestSHA256 = testZeroDigestV2 },
		"observed record digest": func(value *ResolveOnlyIntentFieldsV2) { value.ObservedRecordSHA256 = testZeroDigestV2 },
		"observed record":        func(value *ResolveOnlyIntentFieldsV2) { value.ObservedRecordRaw = nil },
		"operation": func(value *ResolveOnlyIntentFieldsV2) {
			value.Operation = finalityanchorexactresultv2.OperationFinalize
		},
		"revision": func(value *ResolveOnlyIntentFieldsV2) { value.WitnessPolicyRevision = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			value := base
			mutate(&value)
			if _, err := NewResolveOnlyIntentV2(value); ClassOfV2(err) != FailureIntentV2 {
				t.Fatalf("class=%s err=%v", ClassOfV2(err), err)
			}
		})
	}
	if _, err := NewIntentHandleV2(""); ClassOfV2(err) != FailureIntentV2 {
		t.Fatalf("empty handle: %v", err)
	}
	if _, err := (IntentHandleV2{}).IntentIDV2(); ClassOfV2(err) != FailureIntentV2 {
		t.Fatalf("zero handle: %v", err)
	}
	if _, err := (VerifiedAdmissionV2{}).ValidThroughV2(); ClassOfV2(err) != FailureInternalV2 {
		t.Fatalf("zero admission: %v", err)
	}
	if _, err := NewEngineV2(nil); ClassOfV2(err) != FailureInternalV2 {
		t.Fatalf("nil engine store: %v", err)
	}
	engine, _ := NewEngineV2(newMemoryAdmissionStoreV2(fixture, mustIntentValueV2(t, base), fixture.prepareState))
	if err := engine.Admit(context.Background(), IntentHandleV2{}, fixture.prepareRecord); ClassOfV2(err) != FailureIntentV2 {
		t.Fatalf("zero handle Admit: %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	handle, _ := NewIntentHandleV2(base.IntentID)
	if err := engine.Admit(canceled, handle, fixture.prepareRecord); ClassOfV2(err) != FailureUnavailableV2 {
		t.Fatalf("canceled Admit: %v", err)
	}
}

func newMemoryAdmissionStoreV2(
	fixture admissionFixtureV2,
	intent ResolveOnlyIntentV2,
	state finalityanchorexactledgerv2.StateV2,
) *memoryAdmissionStoreV2 {
	return &memoryAdmissionStoreV2{
		intent: intent, policy: fixture.policy, state: state,
		startNow: fixture.now, completionNow: fixture.now.Add(time.Microsecond),
		consumeNow:      fixture.now.Add(2 * time.Microsecond),
		consumedIntents: map[string]string{}, consumedEffects: map[string]consumedEffectOwnerV2{},
	}
}

func mustIntentV2(
	t *testing.T,
	intentID string,
	effectID string,
	requestRaw []byte,
	record finalityanchorexactledgerv2.RecordV2,
	revision uint64,
) (IntentHandleV2, ResolveOnlyIntentV2) {
	t.Helper()
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	recordRaw, err := record.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	recordDigest, err := record.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	handle, err := NewIntentHandleV2(intentID)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := NewResolveOnlyIntentV2(ResolveOnlyIntentFieldsV2{
		IntentID: intentID, EffectID: effectID, PrincipalID: testPrincipalV2,
		DurableIntentSHA256: sha256V2([]byte("durable-" + intentID)),
		StateNamespace:      request.StateNamespace, Operation: request.Operation,
		IdempotencyKey: request.IdempotencyKey, CanonicalRequestRaw: requestRaw,
		MutationRequestSHA256: digest, Phase: IntentPhaseResolveOnlyV2,
		ObservedRecordRaw: recordRaw, ObservedRecordSHA256: recordDigest,
		WitnessEndpointPolicySHA256: testWitnessEndpointPolicyV2, WitnessPolicyRevision: revision,
	})
	if err != nil {
		t.Fatal(err)
	}
	return handle, intent
}

func mustIntentValueV2(t *testing.T, fields ResolveOnlyIntentFieldsV2) ResolveOnlyIntentV2 {
	t.Helper()
	value, err := NewResolveOnlyIntentV2(fields)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func sameStateTestV2(left, right finalityanchorexactledgerv2.StateV2) bool {
	leftDigest, leftErr := left.SHA256V2()
	rightDigest, rightErr := right.SHA256V2()
	return leftErr == nil && rightErr == nil && leftDigest == rightDigest
}

var _ TransactionalStoreV2 = (*memoryAdmissionStoreV2)(nil)
var _ TransactionV2 = (*memoryAdmissionTxV2)(nil)
