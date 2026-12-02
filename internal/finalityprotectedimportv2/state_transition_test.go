package finalityprotectedimportv2

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

// inspectStateTransitionPlanV2 is test-only. Production exposes scalar claims
// only and deliberately has no accessor that can return a predicted StateV5.
func inspectStateTransitionPlanV2(plan verifiedStateTransitionPlanV2) (stateTransitionPlanClaimsV2, stateTransitionPlanBindingV2, bool) {
	claims, ok := plan.planV2()
	if !ok {
		return stateTransitionPlanClaimsV2{}, stateTransitionPlanBindingV2{}, false
	}
	return claims, cloneStateTransitionBindingV2(plan.binding), true
}

func cloneStateTransitionBindingV2(value stateTransitionPlanBindingV2) stateTransitionPlanBindingV2 {
	value.CurrentStateV5 = cloneStateTransitionStateV2(value.CurrentStateV5)
	value.PredictedStateV5 = cloneStateTransitionStateV2(value.PredictedStateV5)
	return value
}

func TestStateTransitionPlanV2AuthenticatedCutoffIsNotCallerInput(t *testing.T) {
	for _, authority := range []any{
		HandoffAuthorityV2{},
		BundleAdvanceCompositionAuthorityV2{},
		RootRotationCompositionAuthorityV2{},
	} {
		typeOf := reflect.TypeOf(authority)
		if _, exists := typeOf.FieldByName("AttestationSignedAt"); exists {
			t.Fatalf("%s lets callers self-report attestation SignedAt", typeOf.Name())
		}
		if _, exists := typeOf.FieldByName("HandoffAttestationSignedAt"); exists {
			t.Fatalf("%s lets callers self-report Handoff attestation SignedAt", typeOf.Name())
		}
	}
}

func TestDeriveBundleAdvanceStatePlanV2PredictsExactFrozenFloor(t *testing.T) {
	composition, currentRaw := newBundleStatePlanCompositionV2(t, nil)
	plan, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw)
	if err != nil {
		t.Fatal(err)
	}
	claims, binding, ok := inspectStateTransitionPlanV2(plan)
	if !ok {
		t.Fatal("valid bundle state plan seal rejected")
	}
	delta := composition.claims
	context, _ := composition.protectedContextV2()
	current := binding.CurrentStateV5
	next := binding.PredictedStateV5
	if claims.Operation != bundleAdvanceOperationV2 ||
		claims.CurrentStateV5SHA256 != context.CurrentStateV5SHA256 ||
		claims.NextAnchorEpoch != current.AnchorEpoch+1 ||
		claims.HandoffReceiptArtifactSHA256 != context.HandoffReceiptArtifactSHA256 ||
		claims.HandoffReceiptArtifactSHA256 == context.HandoffReceiptSelfSHA256 ||
		claims.HandoffAttestationSignedAt != context.HandoffAttestationSignedAt ||
		binding.HandoffAttestationSignedAt != context.HandoffAttestationSignedAt ||
		claims.NextBundleSequence != delta.NextBundleSequence ||
		claims.NextBundleSHA256 != delta.NextBundleSHA256 ||
		claims.NewRootSHA256 != "" || claims.NextRotationSequence != 0 || claims.NextRotationSHA256 != "" ||
		claims.CompletedAt != delta.CompletedAt || claims.ValidUntil != delta.ValidUntil {
		t.Fatalf("unexpected bundle plan: %#v", claims)
	}
	if next.RootSHA256 != current.RootSHA256 ||
		next.EmergencyRootSHA256 != current.EmergencyRootSHA256 ||
		next.MinimumBundleSequence != delta.NextBundleSequence ||
		next.CurrentBundleSHA256 != delta.NextBundleSHA256 ||
		next.RotationSequence != current.RotationSequence ||
		next.CurrentRotationSHA256 != current.CurrentRotationSHA256 ||
		next.RevocationSequence != current.RevocationSequence ||
		next.CurrentRevocationSHA256 != current.CurrentRevocationSHA256 ||
		!reflect.DeepEqual(next.RevokedTargets, current.RevokedTargets) ||
		next.AnchorCheckpointSHA256 != current.AnchorCheckpointSHA256 ||
		next.PendingPrepareSHA256 != bundleAdvanceZeroDigestV2 {
		t.Fatalf("bundle plan changed a protected invariant: current=%#v next=%#v", current, next)
	}
	wantFloor, floorErr := finalitytrustfloor.AnchorFloorSHA256V5(next)
	if floorErr != nil || claims.NextAnchorFloorSHA256 != wantFloor {
		t.Fatalf("predicted floor=%q want=%q err=%v", claims.NextAnchorFloorSHA256, wantFloor, floorErr)
	}
	if len(next.ConsumedHandoffs) != 1 ||
		next.ConsumedHandoffs[0].ChallengeSHA256 != claims.ConsumedChallengeSHA256 ||
		next.ConsumedHandoffs[0].ExpiresAt != claims.ConsumedChallengeExpiresAt {
		t.Fatalf("unexpected replay ledger: %#v", next.ConsumedHandoffs)
	}
}

func TestDeriveRootRotationStatePlanV2PredictsExactFrozenFloor(t *testing.T) {
	composition, currentRaw := newRootStatePlanCompositionV2(t, nil)
	plan, err := deriveRootRotationStatePlanV2(composition, currentRaw)
	if err != nil {
		t.Fatal(err)
	}
	claims, binding, ok := inspectStateTransitionPlanV2(plan)
	if !ok {
		t.Fatal("valid root-rotation state plan seal rejected")
	}
	delta := composition.claims
	context, _ := composition.protectedContextV2()
	current := binding.CurrentStateV5
	next := binding.PredictedStateV5
	if claims.Operation != rootRotationOperationV2 ||
		claims.HandoffReceiptArtifactSHA256 != context.HandoffReceiptArtifactSHA256 ||
		claims.HandoffAttestationSignedAt != context.HandoffAttestationSignedAt ||
		binding.HandoffAttestationSignedAt != context.HandoffAttestationSignedAt ||
		claims.NewRootSHA256 != delta.NewRootSHA256 ||
		claims.NextRotationSequence != delta.NextRotationSequence ||
		claims.NextRotationSHA256 != delta.NextRotationSHA256 ||
		claims.NextBundleSequence != 0 || claims.NextBundleSHA256 != "" ||
		claims.NextAnchorEpoch != current.AnchorEpoch+1 {
		t.Fatalf("unexpected root plan: %#v", claims)
	}
	if next.RootSHA256 != delta.NewRootSHA256 ||
		next.RotationSequence != delta.NextRotationSequence ||
		next.CurrentRotationSHA256 != delta.NextRotationSHA256 ||
		next.EmergencyRootSHA256 != current.EmergencyRootSHA256 ||
		next.MinimumBundleSequence != current.MinimumBundleSequence ||
		next.CurrentBundleSHA256 != current.CurrentBundleSHA256 ||
		next.RevocationSequence != current.RevocationSequence ||
		next.CurrentRevocationSHA256 != current.CurrentRevocationSHA256 ||
		!reflect.DeepEqual(next.RevokedTargets, current.RevokedTargets) ||
		next.AnchorCheckpointSHA256 != current.AnchorCheckpointSHA256 ||
		next.PendingPrepareSHA256 != rootRotationZeroDigestV2 {
		t.Fatalf("root plan changed a protected invariant: current=%#v next=%#v", current, next)
	}
	wantFloor, floorErr := finalitytrustfloor.AnchorFloorSHA256V5(next)
	if floorErr != nil || claims.NextAnchorFloorSHA256 != wantFloor {
		t.Fatalf("predicted floor=%q want=%q err=%v", claims.NextAnchorFloorSHA256, wantFloor, floorErr)
	}
}

func TestStateTransitionPlanV2UsesAuthenticatedSignedAtCutoffForPruningAndSorting(t *testing.T) {
	composition, currentRaw := newBundleStatePlanCompositionV2(t, func(state *finalitytrustfloor.StateV5, signedAt time.Time) {
		state.ConsumedHandoffs = []finalitytrustfloor.ConsumedHandoffV4{
			{ChallengeSHA256: shaHexV2([]byte("expired-before-cutoff")), ExpiresAt: formatTimeV2(signedAt.Add(-time.Microsecond))},
			{ChallengeSHA256: shaHexV2([]byte("expires-at-cutoff")), ExpiresAt: formatTimeV2(signedAt)},
			{ChallengeSHA256: shaHexV2([]byte("live-after-cutoff")), ExpiresAt: formatTimeV2(signedAt.Add(time.Microsecond))},
			{ChallengeSHA256: shaHexV2([]byte("live-later")), ExpiresAt: formatTimeV2(signedAt.Add(time.Hour))},
		}
		sort.Slice(state.ConsumedHandoffs, func(i, j int) bool {
			return state.ConsumedHandoffs[i].ChallengeSHA256 < state.ConsumedHandoffs[j].ChallengeSHA256
		})
	})
	plan, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw)
	if err != nil {
		t.Fatal(err)
	}
	claims, binding, ok := inspectStateTransitionPlanV2(plan)
	if !ok {
		t.Fatal("valid pruning plan rejected")
	}
	got := binding.PredictedStateV5.ConsumedHandoffs
	signedAt, _ := parseTimeV2(claims.HandoffAttestationSignedAt)
	completedAt, _ := parseTimeV2(claims.CompletedAt)
	if !completedAt.After(signedAt) {
		t.Fatalf("fixture must prove CompletedAt is later than authenticated cutoff: signed=%s completed=%s", signedAt, completedAt)
	}
	want := []string{
		shaHexV2([]byte("live-after-cutoff")),
		shaHexV2([]byte("live-later")),
		claims.ConsumedChallengeSHA256,
	}
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("retained=%#v want digests=%#v", got, want)
	}
	for index := range want {
		if got[index].ChallengeSHA256 != want[index] {
			t.Fatalf("retained=%#v want digests=%#v", got, want)
		}
	}
}

func TestStateTransitionPlanV2RejectsDuplicateBeforeExpiryPruning(t *testing.T) {
	composition, currentRaw := newBundleStatePlanCompositionV2(t, nil)
	challenge := composition.claims.ConsumedChallengeSHA256
	completedAt, _ := parseTimeV2(composition.claims.CompletedAt)
	composition, currentRaw = resealBundleStatePlanCurrentV2(t, composition, currentRaw, func(state *finalitytrustfloor.StateV5) {
		state.ConsumedHandoffs = []finalitytrustfloor.ConsumedHandoffV4{{
			ChallengeSHA256: challenge,
			ExpiresAt:       formatTimeV2(completedAt.Add(-time.Hour)),
		}}
	})
	if _, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw); ClassOfV2(err) != FailureRollbackV2 {
		t.Fatalf("expired duplicate got %#v (%s)", err, ClassOfV2(err))
	}
}

func TestStateTransitionPlanV2RejectsExactStateMismatchAndNoncanonicalState(t *testing.T) {
	composition, currentRaw := newBundleStatePlanCompositionV2(t, nil)
	state, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(currentRaw))
	if err != nil {
		t.Fatal(err)
	}
	state.AnchorCheckpointSHA256 = shaHexV2([]byte("different-anchor-checkpoint"))
	changedRaw, err := finalitytrustfloor.CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = deriveBundleAdvanceStatePlanV2(composition, string(changedRaw)); ClassOfV2(err) != FailureTrustV2 {
		t.Fatalf("different exact state got %#v (%s)", err, ClassOfV2(err))
	}

	indented, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	composition.context.CurrentStateV5SHA256 = shaHexV2(indented)
	resealBundleStatePlanCompositionV2(t, &composition)
	if _, err = deriveBundleAdvanceStatePlanV2(composition, string(indented)); ClassOfV2(err) != FailureCanonicalV2 {
		t.Fatalf("noncanonical exact state got %#v (%s)", err, ClassOfV2(err))
	}
}

func TestStateTransitionPlanV2RejectsPendingAndEpochOverflow(t *testing.T) {
	tests := []struct {
		name     string
		expected FailureClassV2
		mutate   func(*finalitytrustfloor.StateV5)
	}{
		{name: "pending prepare", expected: FailureBindingV2, mutate: func(state *finalitytrustfloor.StateV5) {
			state.PendingPrepareSHA256 = shaHexV2([]byte("pending-prepare"))
		}},
		{name: "anchor epoch overflow", expected: FailureRollbackV2, mutate: func(state *finalitytrustfloor.StateV5) {
			state.AnchorEpoch = math.MaxUint64
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			composition, currentRaw := newBundleStatePlanCompositionV2(t, nil)
			composition, currentRaw = resealBundleStatePlanCurrentV2(t, composition, currentRaw, test.mutate)
			if _, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw); ClassOfV2(err) != test.expected {
				t.Fatalf("got %#v (%s), want %s", err, ClassOfV2(err), test.expected)
			}
		})
	}
}

func TestStateTransitionPlanV2RejectsRotationSequenceOverflow(t *testing.T) {
	composition, currentRaw := newRootStatePlanCompositionV2(t, nil)
	composition, currentRaw = resealRootStatePlanCurrentV2(t, composition, currentRaw, func(state *finalitytrustfloor.StateV5) {
		state.RotationSequence = math.MaxUint64
		state.CurrentRotationSHA256 = shaHexV2([]byte("rotation-max"))
	})
	if _, err := deriveRootRotationStatePlanV2(composition, currentRaw); ClassOfV2(err) != FailureRollbackV2 {
		t.Fatalf("rotation overflow got %#v (%s)", err, ClassOfV2(err))
	}
}

func TestStateTransitionPlanV2RejectsLedgerCapacityAndOperationUnion(t *testing.T) {
	composition, currentRaw := newBundleStatePlanCompositionV2(t, nil)
	plan, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw)
	if err != nil {
		t.Fatal(err)
	}
	claims, binding, ok := inspectStateTransitionPlanV2(plan)
	if !ok {
		t.Fatal("valid plan rejected")
	}
	originalCurrent := cloneStateTransitionStateV2(binding.CurrentStateV5)
	completedAt, _ := parseTimeV2(claims.CompletedAt)
	binding.CurrentStateV5.ConsumedHandoffs = make([]finalitytrustfloor.ConsumedHandoffV4, 0, stateTransitionMaximumHandoffs)
	for index := 0; len(binding.CurrentStateV5.ConsumedHandoffs) < stateTransitionMaximumHandoffs; index++ {
		digest := shaHexV2([]byte(fmt.Sprintf("live-capacity-%04d", index)))
		if digest == claims.ConsumedChallengeSHA256 {
			continue
		}
		binding.CurrentStateV5.ConsumedHandoffs = append(binding.CurrentStateV5.ConsumedHandoffs, finalitytrustfloor.ConsumedHandoffV4{
			ChallengeSHA256: digest,
			ExpiresAt:       formatTimeV2(completedAt.Add(time.Hour)),
		})
	}
	sort.Slice(binding.CurrentStateV5.ConsumedHandoffs, func(i, j int) bool {
		return binding.CurrentStateV5.ConsumedHandoffs[i].ChallengeSHA256 < binding.CurrentStateV5.ConsumedHandoffs[j].ChallengeSHA256
	})
	if _, err := predictedStateTransitionV2(binding.CurrentStateV5, claims); ClassOfV2(err) != FailureBindingV2 {
		t.Fatalf("full live ledger got %#v (%s)", err, ClassOfV2(err))
	}

	claims.NewRootSHA256 = shaHexV2([]byte("forbidden-root-delta"))
	if _, err := predictedStateTransitionV2(originalCurrent, claims); ClassOfV2(err) != FailureRollbackV2 {
		t.Fatalf("mixed bundle/root delta got %#v (%s)", err, ClassOfV2(err))
	}
	rootComposition, rootRaw := newRootStatePlanCompositionV2(t, nil)
	rootPlan, err := deriveRootRotationStatePlanV2(rootComposition, rootRaw)
	if err != nil {
		t.Fatal(err)
	}
	rootClaims, rootBinding, _ := inspectStateTransitionPlanV2(rootPlan)
	rootClaims.NextBundleSequence = rootBinding.CurrentStateV5.MinimumBundleSequence + 1
	rootClaims.NextBundleSHA256 = shaHexV2([]byte("forbidden-bundle-delta"))
	if _, err := predictedStateTransitionV2(rootBinding.CurrentStateV5, rootClaims); ClassOfV2(err) != FailureRollbackV2 {
		t.Fatalf("mixed root/bundle delta got %#v (%s)", err, ClassOfV2(err))
	}
}

func TestStateTransitionPlanV2RejectsTamperingAndArtifactSelfSubstitution(t *testing.T) {
	composition, currentRaw := newBundleStatePlanCompositionV2(t, nil)
	context, _ := composition.protectedContextV2()
	composition.context.HandoffReceiptArtifactSHA256 = context.HandoffReceiptSelfSHA256
	resealBundleStatePlanCompositionV2(t, &composition)
	if _, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw); ClassOfV2(err) != FailureBindingV2 {
		t.Fatalf("receipt self substituted for artifact got %#v (%s)", err, ClassOfV2(err))
	}
	rootComposition, rootCurrentRaw := newRootStatePlanCompositionV2(t, nil)
	rootContext, _ := rootComposition.protectedContextV2()
	rootComposition.binding.HandoffReceiptArtifactSHA256 = rootContext.HandoffReceiptSelfSHA256
	resealRootStatePlanCompositionV2(t, &rootComposition)
	if _, err := deriveRootRotationStatePlanV2(rootComposition, rootCurrentRaw); ClassOfV2(err) != FailureBindingV2 {
		t.Fatalf("root receipt self substituted for artifact got %#v (%s)", err, ClassOfV2(err))
	}

	composition, currentRaw = newBundleStatePlanCompositionV2(t, nil)
	plan, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw)
	if err != nil {
		t.Fatal(err)
	}
	var zero verifiedStateTransitionPlanV2
	if _, ok := zero.planV2(); ok {
		t.Fatal("zero state plan accepted")
	}
	tests := []struct {
		name   string
		mutate func(*verifiedStateTransitionPlanV2)
	}{
		{name: "operation", mutate: func(value *verifiedStateTransitionPlanV2) { value.claims.Operation = rootRotationOperationV2 }},
		{name: "floor", mutate: func(value *verifiedStateTransitionPlanV2) {
			value.claims.NextAnchorFloorSHA256 = shaHexV2([]byte("wrong-predicted-floor"))
		}},
		{name: "artifact to self", mutate: func(value *verifiedStateTransitionPlanV2) {
			value.claims.HandoffReceiptArtifactSHA256 = value.binding.HandoffReceiptSelfSHA256
		}},
		{name: "authenticated cutoff claim", mutate: func(value *verifiedStateTransitionPlanV2) {
			value.claims.HandoffAttestationSignedAt = formatTimeV2(time.Now().UTC())
		}},
		{name: "authenticated cutoff binding", mutate: func(value *verifiedStateTransitionPlanV2) {
			value.binding.HandoffAttestationSignedAt = formatTimeV2(time.Now().UTC())
		}},
		{name: "current state body", mutate: func(value *verifiedStateTransitionPlanV2) {
			value.binding.CurrentStateV5.AnchorCheckpointSHA256 = shaHexV2([]byte("tampered-current"))
		}},
		{name: "predicted state body", mutate: func(value *verifiedStateTransitionPlanV2) {
			value.binding.PredictedStateV5.EmergencyRootSHA256 = shaHexV2([]byte("tampered-predicted"))
		}},
		{name: "predicted ledger", mutate: func(value *verifiedStateTransitionPlanV2) {
			value.binding.PredictedStateV5.ConsumedHandoffs[0].ExpiresAt = formatTimeV2(time.Now().UTC())
		}},
		{name: "seal", mutate: func(value *verifiedStateTransitionPlanV2) { value.seal[0] ^= 0xff }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := plan
			candidate.binding = cloneStateTransitionBindingV2(plan.binding)
			test.mutate(&candidate)
			if _, ok := candidate.planV2(); ok {
				t.Fatal("tampered state plan accepted")
			}
		})
	}

	composition.seal[0] ^= 0xff
	if _, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw); ClassOfV2(err) != FailureTrustV2 {
		t.Fatalf("tampered composition got %#v (%s)", err, ClassOfV2(err))
	}
}

func TestStateTransitionPlanV2TestInspectionDeepCopiesSlices(t *testing.T) {
	composition, currentRaw := newBundleStatePlanCompositionV2(t, func(state *finalitytrustfloor.StateV5, _ time.Time) {
		state.RevocationSequence = 1
		state.CurrentRevocationSHA256 = shaHexV2([]byte("state-plan-revocation"))
		state.RevokedTargets = []finalitytrustfloor.RevokedTargetV3{{
			Kind: "VERIFIER_BUILD", Value: shaHexV2([]byte("unrelated-revoked-build")),
		}}
	})
	plan, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw)
	if err != nil {
		t.Fatal(err)
	}
	_, first, ok := inspectStateTransitionPlanV2(plan)
	if !ok || len(first.CurrentStateV5.RevokedTargets) == 0 || len(first.PredictedStateV5.ConsumedHandoffs) == 0 {
		t.Fatal("fixture did not expose copied private ledgers")
	}
	first.CurrentStateV5.RevokedTargets[0].Value = shaHexV2([]byte("alias-current"))
	first.PredictedStateV5.RevokedTargets[0].Value = shaHexV2([]byte("alias-predicted"))
	first.PredictedStateV5.ConsumedHandoffs[0].ChallengeSHA256 = shaHexV2([]byte("alias-handoff"))
	_, second, ok := inspectStateTransitionPlanV2(plan)
	if !ok || second.CurrentStateV5.RevokedTargets[0].Value == first.CurrentStateV5.RevokedTargets[0].Value ||
		second.PredictedStateV5.RevokedTargets[0].Value == first.PredictedStateV5.RevokedTargets[0].Value ||
		second.PredictedStateV5.ConsumedHandoffs[0].ChallengeSHA256 == first.PredictedStateV5.ConsumedHandoffs[0].ChallengeSHA256 {
		t.Fatal("private state accessor leaked a mutable slice alias")
	}
}

func TestStateTransitionPlanV2IsDeterministicAndUsesNoFreshClock(t *testing.T) {
	composition, currentRaw := newBundleStatePlanCompositionV2(t, nil)
	first, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw)
	if err != nil {
		t.Fatal(err)
	}
	second, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw)
	if err != nil {
		t.Fatal(err)
	}
	firstClaims, firstBinding, firstOK := inspectStateTransitionPlanV2(first)
	secondClaims, secondBinding, secondOK := inspectStateTransitionPlanV2(second)
	if !firstOK || !secondOK || firstClaims != secondClaims ||
		!stateTransitionStatesEqualV2(firstBinding.CurrentStateV5, secondBinding.CurrentStateV5) ||
		!stateTransitionStatesEqualV2(firstBinding.PredictedStateV5, secondBinding.PredictedStateV5) ||
		first.seal != second.seal {
		t.Fatal("same sealed composition and state did not produce the same plan")
	}
}

func TestStateTransitionPlanV2RejectsInvalidSealedTimes(t *testing.T) {
	tests := []struct {
		name     string
		expected FailureClassV2
		mutate   func(*VerifiedBundleAdvanceCompositionV2)
	}{
		{name: "noncanonical completed", expected: FailureBindingV2, mutate: func(value *VerifiedBundleAdvanceCompositionV2) {
			value.claims.CompletedAt = "2026-08-09T00:00:00Z"
			value.context.CompletedAt = value.claims.CompletedAt
		}},
		{name: "noncanonical authenticated signed at", expected: FailureBindingV2, mutate: func(value *VerifiedBundleAdvanceCompositionV2) {
			value.context.HandoffAttestationSignedAt = "2026-08-09T00:00:00Z"
		}},
		{name: "authenticated signed at after completion", expected: FailureTimeV2, mutate: func(value *VerifiedBundleAdvanceCompositionV2) {
			completed, _ := parseTimeV2(value.claims.CompletedAt)
			value.context.HandoffAttestationSignedAt = formatTimeV2(completed.Add(time.Microsecond))
		}},
		{name: "exact validity margin", expected: FailureTimeV2, mutate: func(value *VerifiedBundleAdvanceCompositionV2) {
			completed, _ := parseTimeV2(value.claims.CompletedAt)
			value.claims.ValidUntil = formatTimeV2(completed.Add(minimumValidityV2))
			value.context.ValidUntil = value.claims.ValidUntil
		}},
		{name: "expiry before valid until", expected: FailureTimeV2, mutate: func(value *VerifiedBundleAdvanceCompositionV2) {
			completed, _ := parseTimeV2(value.claims.CompletedAt)
			value.claims.ConsumedChallengeExpiresAt = formatTimeV2(completed.Add(31 * time.Second))
			value.context.ConsumedChallengeExpiresAt = value.claims.ConsumedChallengeExpiresAt
			value.context.HandoffValidUntil = value.claims.ConsumedChallengeExpiresAt
			value.claims.ValidUntil = formatTimeV2(completed.Add(32 * time.Second))
			value.context.ValidUntil = value.claims.ValidUntil
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			composition, currentRaw := newBundleStatePlanCompositionV2(t, nil)
			test.mutate(&composition)
			resealBundleStatePlanCompositionV2(t, &composition)
			if _, err := deriveBundleAdvanceStatePlanV2(composition, currentRaw); ClassOfV2(err) != test.expected {
				t.Fatalf("got %#v (%s), want %s", err, ClassOfV2(err), test.expected)
			}
		})
	}
}

func newBundleStatePlanCompositionV2(
	t *testing.T,
	mutate func(*finalitytrustfloor.StateV5, time.Time),
) (VerifiedBundleAdvanceCompositionV2, string) {
	t.Helper()
	fixture := newBundleAdvanceCompositionFixtureV2(t)
	composition, err := VerifyBundleAdvanceCompositionV2(fixture.handoff, fixture.trust, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	currentRaw := fixture.authority.CurrentStateV5
	if mutate != nil {
		context, ok := composition.protectedContextV2()
		if !ok {
			t.Fatal("bundle composition context rejected")
		}
		signedAt, ok := parseTimeV2(context.HandoffAttestationSignedAt)
		if !ok {
			t.Fatal("bundle fixture has invalid authenticated SignedAt")
		}
		composition, currentRaw = resealBundleStatePlanCurrentV2(t, composition, currentRaw, func(state *finalitytrustfloor.StateV5) {
			mutate(state, signedAt)
		})
	}
	return composition, currentRaw
}

func newRootStatePlanCompositionV2(
	t *testing.T,
	mutate func(*finalitytrustfloor.StateV5, time.Time),
) (VerifiedRootRotationCompositionV2, string) {
	t.Helper()
	fixture := newRootRotationCompositionFixtureV2(t, "state-plan", nil)
	composition, err := VerifyRootRotationCompositionV2(fixture.handoff, fixture.rotation, fixture.authority, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	currentRaw := fixture.authority.CurrentStateV5
	if mutate != nil {
		context, ok := composition.protectedContextV2()
		if !ok {
			t.Fatal("root composition context rejected")
		}
		signedAt, ok := parseTimeV2(context.HandoffAttestationSignedAt)
		if !ok {
			t.Fatal("root fixture has invalid authenticated SignedAt")
		}
		composition, currentRaw = resealRootStatePlanCurrentV2(t, composition, currentRaw, func(state *finalitytrustfloor.StateV5) {
			mutate(state, signedAt)
		})
	}
	return composition, currentRaw
}

func resealBundleStatePlanCurrentV2(
	t *testing.T,
	composition VerifiedBundleAdvanceCompositionV2,
	currentRaw string,
	mutate func(*finalitytrustfloor.StateV5),
) (VerifiedBundleAdvanceCompositionV2, string) {
	t.Helper()
	state, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(currentRaw))
	if err != nil {
		t.Fatal(err)
	}
	mutate(&state)
	raw, err := finalitytrustfloor.CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	composition.context.CurrentStateV5SHA256 = shaHexV2(raw)
	resealBundleStatePlanCompositionV2(t, &composition)
	return composition, string(raw)
}

func resealRootStatePlanCurrentV2(
	t *testing.T,
	composition VerifiedRootRotationCompositionV2,
	currentRaw string,
	mutate func(*finalitytrustfloor.StateV5),
) (VerifiedRootRotationCompositionV2, string) {
	t.Helper()
	state, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(currentRaw))
	if err != nil {
		t.Fatal(err)
	}
	mutate(&state)
	raw, err := finalitytrustfloor.CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	composition.binding.CurrentStateV5SHA256 = shaHexV2(raw)
	resealRootStatePlanCompositionV2(t, &composition)
	return composition, string(raw)
}

func resealBundleStatePlanCompositionV2(t *testing.T, composition *VerifiedBundleAdvanceCompositionV2) {
	t.Helper()
	seal, ok := bundleAdvanceCompositionSealV2(composition.claims, composition.context)
	if !ok {
		t.Fatal("cannot reseal bundle composition fixture")
	}
	composition.seal = seal
}

func resealRootStatePlanCompositionV2(t *testing.T, composition *VerifiedRootRotationCompositionV2) {
	t.Helper()
	seal, ok := rootRotationCompositionSealV2(composition.claims, composition.binding)
	if !ok {
		t.Fatal("cannot reseal root composition fixture")
	}
	composition.seal = seal
}

func TestStateTransitionPlanV2RejectsEmptyAndOversizedCurrentState(t *testing.T) {
	composition, _ := newBundleStatePlanCompositionV2(t, nil)
	for _, current := range []string{"", strings.Repeat("x", maximumEvidenceBytesV2+1)} {
		if _, err := deriveBundleAdvanceStatePlanV2(composition, current); ClassOfV2(err) != FailureInputV2 {
			t.Fatalf("length %d got %#v (%s)", len(current), err, ClassOfV2(err))
		}
	}
}
