package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityanchorwitnessfixture"
)

type admissionStoreV2 struct {
	locked     finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2
	stored     finalityanchorwitnessadmissionv2.StoredConsumptionV2
	storedErr  error
	outerErr   error
	outerCalls int
	loadCalls  int
}

type admissionTxV2 struct{ store *admissionStoreV2 }

func (store *admissionStoreV2) WithLinearizableConsumptionResolution(
	ctx context.Context,
	_ finalityanchorwitnessadmissionv2.IntentHandleV2,
	_ finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorwitnessadmissionv2.ConsumptionResolutionTransactionV2) error,
) error {
	store.outerCalls++
	if ctx == nil || fn == nil {
		return finalityanchorwitnessadmissionv2.ErrStoreInvariantV2
	}
	if err := fn(&admissionTxV2{store: store}); err != nil {
		return err
	}
	return store.outerErr
}

func (tx *admissionTxV2) LoadExistingIntentAndEffectForUpdate(
	context.Context,
	finalityanchorwitnessadmissionv2.IntentHandleV2,
) (finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2, error) {
	tx.store.loadCalls++
	return tx.store.locked, nil
}

func (tx *admissionTxV2) LoadExactConsumptionForUpdate(
	context.Context,
	finalityanchorwitnessadmissionv2.LockedConsumptionIntentV2,
) (finalityanchorwitnessadmissionv2.StoredConsumptionV2, error) {
	tx.store.loadCalls++
	return tx.store.stored, tx.store.storedErr
}

type armStoreV2 struct {
	authority finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2
}
type armTxV2 struct{ store *armStoreV2 }

func (store *armStoreV2) WithLinearizableFenceArm(
	_ context.Context,
	_ finalityanchorwitnessdispatchfencev2.FenceSpecV2,
	fn func(finalityanchorwitnessdispatchfencev2.ArmTransactionV2) error,
) error {
	return fn(&armTxV2{store: store})
}

func (tx *armTxV2) LoadCurrentArmAuthorityForUpdate(
	context.Context,
	finalityanchorwitnessdispatchfencev2.FenceSpecV2,
) (finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2, error) {
	return tx.store.authority, nil
}

func (*armTxV2) InsertOrLoadArmedFence(
	_ context.Context,
	armed finalityanchorwitnessdispatchfencev2.ArmedFenceV2,
) (finalityanchorwitnessdispatchfencev2.ArmSlotV2, error) {
	return finalityanchorwitnessdispatchfencev2.NewKnownNewArmedSlotV2(armed)
}

type fenceStoreV2 struct {
	stored       finalityanchorwitnessadmissionv2.StoredConsumptionV2
	slot         finalityanchorwitnessdispatchfencev2.ConsumptionFenceSlotV2
	outerErr     error
	outerCalls   int
	callbackCall int
	consumeCalls int
}

type fenceTxV2 struct {
	store   *fenceStoreV2
	pending *finalityanchorwitnessdispatchfencev2.ConsumedFenceV2
}

func (store *fenceStoreV2) WithLinearizableFenceConsumption(
	ctx context.Context,
	_ finalityanchorwitnessdispatchfencev2.ConsumptionExpectationV2,
	fn func(finalityanchorwitnessdispatchfencev2.ConsumptionTransactionV2) error,
) error {
	store.outerCalls++
	if ctx == nil || fn == nil {
		return finalityanchorwitnessdispatchfencev2.ErrStoreInvariantV2
	}
	store.callbackCall++
	tx := &fenceTxV2{store: store}
	if err := fn(tx); err != nil {
		return err
	}
	if store.outerErr != nil {
		return store.outerErr
	}
	if tx.pending != nil {
		slot, err := finalityanchorwitnessdispatchfencev2.NewConsumedConsumptionFenceSlotV2(*tx.pending)
		if err != nil {
			return err
		}
		store.slot = slot
	}
	return nil
}

func (tx *fenceTxV2) LoadExactStoredConsumptionForUpdate(
	context.Context,
	finalityanchorwitnessdispatchfencev2.ConsumptionExpectationV2,
) (finalityanchorwitnessadmissionv2.StoredConsumptionV2, error) {
	return tx.store.stored, nil
}

func (tx *fenceTxV2) LoadFenceForConsumptionForUpdate(
	context.Context,
	finalityanchorwitnessdispatchfencev2.ConsumptionExpectationV2,
) (finalityanchorwitnessdispatchfencev2.ConsumptionFenceSlotV2, error) {
	return tx.store.slot, nil
}

func (tx *fenceTxV2) ConsumeArmedFence(
	_ context.Context,
	armed finalityanchorwitnessdispatchfencev2.ArmedFenceV2,
	stored finalityanchorwitnessadmissionv2.StoredConsumptionV2,
) (finalityanchorwitnessdispatchfencev2.ConsumedFenceV2, error) {
	tx.store.consumeCalls++
	consumed, err := finalityanchorwitnessdispatchfencev2.NewConsumedFenceV2(armed, stored)
	if err == nil {
		tx.pending = &consumed
	}
	return consumed, err
}

type fixtureV2 struct {
	handle    finalityanchorwitnessadmissionv2.IntentHandleV2
	expected  finalityanchorwitnessadmissionv2.ExpectedConsumptionV2
	admission *admissionStoreV2
	fence     *fenceStoreV2
}

func assemblyFixtureV2(t *testing.T, suffix, phase string) fixtureV2 {
	t.Helper()
	selector, stored := finalityanchorwitnessfixture.StoredConsumptionV2(t, suffix)
	fields, err := stored.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	record, err := stored.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	recordRaw, _ := record.CanonicalCopyV2()
	inputs, err := record.VerificationInputsV2()
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, _ := inputs.CanonicalRequestCopyV2()
	locked, err := finalityanchorwitnessadmissionv2.NewLockedConsumptionIntentV2(
		finalityanchorwitnessadmissionv2.LockedConsumptionIntentFieldsV2{
			IntentID: fields.IntentID, DurableIntentSHA256: fields.DurableIntentSHA256,
			EffectID: fields.EffectID, PrincipalID: fields.PrincipalID,
			StateNamespace: fields.StateNamespace, Operation: fields.Operation,
			IdempotencyKey: fields.IdempotencyKey, CanonicalRequestRaw: requestRaw,
			MutationRequestSHA256: fields.MutationRequestSHA256, ObservedRecordRaw: recordRaw,
			ObservedRecordSHA256: fields.RecordSHA256, Phase: phase,
			WitnessEndpointPolicySHA256: fields.WitnessEndpointPolicySHA256,
			WitnessPolicyRevision:       fields.WitnessPolicyRevision,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	lockedSHA, err := locked.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	stored = finalityanchorwitnessfixture.RebuildStoredConsumptionV2(t, stored, func(value *finalityanchorwitnessadmissionv2.StoredConsumptionFieldsV2) {
		value.IntentSHA256 = lockedSHA
	})
	handle, err := finalityanchorwitnessadmissionv2.NewIntentHandleV2(fields.IntentID)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := finalityanchorwitnessadmissionv2.NewExpectedConsumptionV2(record)
	if err != nil {
		t.Fatal(err)
	}
	armed := armedFixtureV2(t, selector, fields.WitnessEndpointPolicySHA256)
	slot, err := finalityanchorwitnessdispatchfencev2.NewArmedConsumptionFenceSlotV2(armed)
	if err != nil {
		t.Fatal(err)
	}
	return fixtureV2{
		handle: handle, expected: expected,
		admission: &admissionStoreV2{locked: locked, stored: stored},
		fence:     &fenceStoreV2{stored: stored, slot: slot},
	}
}

func armedFixtureV2(
	t *testing.T,
	selector finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2,
	policySHA string,
) finalityanchorwitnessdispatchfencev2.ArmedFenceV2 {
	t.Helper()
	spec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(selector)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := finalityanchorwitnessdispatchfencev2.NewProtectedArmAuthorityV2(
		finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityFieldsV2{
			DurableIntentSHA256: selector.DurableIntentSHA256, IntentID: selector.IntentID,
			EffectID: selector.EffectID, PrincipalID: selector.PrincipalID,
			WitnessNamespace: selector.WitnessNamespace, Operation: selector.Operation,
			IdempotencyKey: selector.IdempotencyKey, MutationRequestSHA256: selector.MutationRequestSHA256,
			WitnessEndpointManifestSHA256: selector.WitnessEndpointManifestSHA256,
			WitnessPolicyRevision:         selector.WitnessPolicyRevision,
			CurrentWitnessPolicySHA256:    policySHA,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(&armStoreV2{authority: authority})
	if err != nil {
		t.Fatal(err)
	}
	result := engine.Arm(context.Background(), spec)
	armed, err := result.ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	return armed
}

func assemblerFixtureV2(t *testing.T, fixture fixtureV2) *AssemblerV2 {
	t.Helper()
	admission, err := finalityanchorwitnessadmissionv2.NewConsumptionResolverV2(fixture.admission)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := finalityanchorwitnessdispatchfencev2.NewConsumptionResolverV2(fixture.fence)
	if err != nil {
		t.Fatal(err)
	}
	assembler, err := NewAssemblerV2(admission, fence)
	if err != nil {
		t.Fatal(err)
	}
	return assembler
}

func TestCompleteKnownNewThenExactReplayWithoutCallerStoredOutcomeV2(t *testing.T) {
	fixture := assemblyFixtureV2(t, "assembly-success", finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
	assembler := assemblerFixtureV2(t, fixture)
	first := assembler.Complete(context.Background(), fixture.handle, fixture.expected)
	if status, err := first.StatusV2(); err != nil || status != CompletionKnownNewV2 {
		t.Fatalf("first status=%s err=%v", status, err)
	}
	firstFence, err := first.ConsumedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	second := assembler.Complete(context.Background(), fixture.handle, fixture.expected)
	if status, statusErr := second.StatusV2(); statusErr != nil || status != CompletionExistingExactV2 {
		t.Fatalf("replay status=%s err=%v", status, statusErr)
	}
	secondFence, err := second.ConsumedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	firstRaw, _ := firstFence.CanonicalCopyV2()
	secondRaw, _ := secondFence.CanonicalCopyV2()
	if !bytes.Equal(firstRaw, secondRaw) || fixture.admission.outerCalls != 2 ||
		fixture.fence.outerCalls != 2 || fixture.fence.consumeCalls != 1 {
		t.Fatalf("chain drift admission=%d fence=%d consume=%d", fixture.admission.outerCalls, fixture.fence.outerCalls, fixture.fence.consumeCalls)
	}
}

func TestCompleteReturnsStorePinnedRollbackRecordWithoutTouchingFenceV2(t *testing.T) {
	fixture := assemblyFixtureV2(t, "assembly-rollback", finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
	fixture.admission.storedErr = finalityanchorwitnessadmissionv2.ErrConsumptionAbsentV2
	assembler := assemblerFixtureV2(t, fixture)
	result := assembler.Complete(context.Background(), fixture.handle, fixture.expected)
	if status, err := result.StatusV2(); err != nil || status != CompletionRolledBackResolveOnlyV2 {
		t.Fatalf("status=%s err=%v", status, err)
	}
	record, err := result.RecordForLocalAdmissionV2()
	if err != nil {
		t.Fatal(err)
	}
	want, _ := fixture.admission.lockedRecordV2()
	gotRaw, _ := record.CanonicalCopyV2()
	wantRaw, _ := want.CanonicalCopyV2()
	if !bytes.Equal(gotRaw, wantRaw) || fixture.fence.outerCalls != 0 {
		t.Fatalf("rollback record/fence drift fenceCalls=%d", fixture.fence.outerCalls)
	}
}

func (store *admissionStoreV2) lockedRecordV2() (finalityanchorexactledgerv2.RecordV2, error) {
	return store.stored.RecordV2()
}

func TestCompleteMapsAdmissionAndFenceFailuresWithoutRetryV2(t *testing.T) {
	admissionCases := []struct {
		name string
		err  error
		want CompletionStatusV2
	}{
		{"unknown", finalityanchorwitnessadmissionv2.ErrCommitUnknownV2, CompletionUnknownV2},
		{"unavailable", finalityanchorwitnessadmissionv2.ErrPreCommitUnavailableV2, CompletionUnavailableV2},
		{"conflict", errors.New("conflict"), CompletionConflictManualV2},
	}
	for _, test := range admissionCases {
		t.Run("admission-"+test.name, func(t *testing.T) {
			fixture := assemblyFixtureV2(t, "assembly-admission-"+test.name, finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
			fixture.admission.outerErr = test.err
			result := assemblerFixtureV2(t, fixture).Complete(context.Background(), fixture.handle, fixture.expected)
			if status, err := result.StatusV2(); err != nil || status != test.want || fixture.admission.outerCalls != 1 || fixture.fence.outerCalls != 0 {
				t.Fatalf("status=%s err=%v admission=%d fence=%d", status, err, fixture.admission.outerCalls, fixture.fence.outerCalls)
			}
		})
	}
	fenceCases := []struct {
		name string
		err  error
		want CompletionStatusV2
	}{
		{"unknown", finalityanchorwitnessdispatchfencev2.ErrCommitUnknownV2, CompletionUnknownV2},
		{"unavailable", finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2, CompletionUnavailableV2},
		{"conflict", finalityanchorwitnessdispatchfencev2.ErrFenceConflictV2, CompletionConflictManualV2},
	}
	for _, test := range fenceCases {
		t.Run("fence-"+test.name, func(t *testing.T) {
			fixture := assemblyFixtureV2(t, "assembly-fence-"+test.name, finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
			fixture.fence.outerErr = test.err
			result := assemblerFixtureV2(t, fixture).Complete(context.Background(), fixture.handle, fixture.expected)
			if status, err := result.StatusV2(); err != nil || status != test.want || fixture.admission.outerCalls != 1 || fixture.fence.outerCalls != 1 {
				t.Fatalf("status=%s err=%v admission=%d fence=%d", status, err, fixture.admission.outerCalls, fixture.fence.outerCalls)
			}
		})
	}
}

func TestAssemblyConstructorCancellationAndCompletionTamperV2(t *testing.T) {
	if _, err := NewAssemblerV2(nil, nil); !errors.Is(err, ErrAssemblyInvariantV2) {
		t.Fatalf("nil constructor err=%v", err)
	}
	fixture := assemblyFixtureV2(t, "assembly-cancel", finalityanchorwitnessadmissionv2.IntentPhaseResolveOnlyV2)
	assembler := assemblerFixtureV2(t, fixture)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	result := assembler.Complete(canceled, fixture.handle, fixture.expected)
	if status, err := result.StatusV2(); err != nil || status != CompletionUnavailableV2 || fixture.admission.outerCalls != 0 {
		t.Fatalf("canceled status=%s err=%v calls=%d", status, err, fixture.admission.outerCalls)
	}
	result.seal = "tampered"
	if _, err := result.StatusV2(); !errors.Is(err, ErrAssemblyInvariantV2) {
		t.Fatalf("tampered status err=%v", err)
	}
	if _, err := (CompletionV2{}).ConsumedFenceV2(); !errors.Is(err, ErrAssemblyInvariantV2) {
		t.Fatalf("zero consumed err=%v", err)
	}
}

var _ finalityanchorwitnessadmissionv2.ConsumptionResolverStoreV2 = (*admissionStoreV2)(nil)
var _ finalityanchorwitnessadmissionv2.ConsumptionResolutionTransactionV2 = (*admissionTxV2)(nil)
var _ finalityanchorwitnessdispatchfencev2.TransactionalArmStoreV2 = (*armStoreV2)(nil)
var _ finalityanchorwitnessdispatchfencev2.ArmTransactionV2 = (*armTxV2)(nil)
var _ finalityanchorwitnessdispatchfencev2.TransactionalConsumptionStoreV2 = (*fenceStoreV2)(nil)
var _ finalityanchorwitnessdispatchfencev2.ConsumptionTransactionV2 = (*fenceTxV2)(nil)
