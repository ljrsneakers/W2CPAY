package finalityprotectedimportv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"math"
	"sort"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

const (
	stateTransitionPlanSealDomainV2 = "W2CPAY_FINALITY_PROTECTED_IMPORT_STATE_TRANSITION_PLAN_V2"
	stateTransitionMaximumHandoffs  = 1024
)

// stateTransitionPlanClaimsV2 is deliberately a scalar-only logical plan. It
// neither exposes a canonical StateV5 nor authorizes an anchor, Store, DB,
// import, release, deployment, or payment effect. The bundle and root fields
// form a strict operation union: exactly one branch is populated.
type stateTransitionPlanClaimsV2 struct {
	Operation                    string `json:"operation"`
	CurrentStateV5SHA256         string `json:"current_state_v5_sha256"`
	NextAnchorEpoch              uint64 `json:"next_anchor_epoch"`
	NextAnchorFloorSHA256        string `json:"next_anchor_floor_sha256"`
	HandoffReceiptArtifactSHA256 string `json:"handoff_receipt_artifact_sha256"`
	HandoffAttestationSignedAt   string `json:"handoff_attestation_signed_at"`
	ConsumedChallengeSHA256      string `json:"consumed_challenge_sha256"`
	ConsumedChallengeExpiresAt   string `json:"consumed_challenge_expires_at"`
	NextBundleSequence           uint64 `json:"next_bundle_sequence"`
	NextBundleSHA256             string `json:"next_bundle_sha256"`
	NewRootSHA256                string `json:"new_root_sha256"`
	NextRotationSequence         uint64 `json:"next_rotation_sequence"`
	NextRotationSHA256           string `json:"next_rotation_sha256"`
	CompletedAt                  string `json:"completed_at"`
	ValidUntil                   string `json:"valid_until"`
}

// stateTransitionPlanBindingV2 keeps state bodies private. No production
// accessor returns either body: the predicted state is consistency evidence,
// never a persistence payload.
type stateTransitionPlanBindingV2 struct {
	CurrentStateV5             finalitytrustfloor.StateV5 `json:"current_state_v5"`
	PredictedStateV5           finalitytrustfloor.StateV5 `json:"predicted_state_v5"`
	HandoffReceiptSelfSHA256   string                     `json:"handoff_receipt_self_sha256"`
	HandoffAttestationSignedAt string                     `json:"handoff_attestation_signed_at"`
}

// verifiedStateTransitionPlanV2 is non-authorizing consistency evidence. Its
// source compositions currently accept caller-selected authority and a
// caller-supplied completion clock; therefore this plan must never be treated
// as protected authority even when its mutation seal is valid.
type verifiedStateTransitionPlanV2 struct {
	claims  stateTransitionPlanClaimsV2
	binding stateTransitionPlanBindingV2
	seal    [sha256.Size]byte
}

// planV2 returns scalar logical claims only. It intentionally cannot return a
// current or predicted canonical StateV5.
func (verified verifiedStateTransitionPlanV2) planV2() (stateTransitionPlanClaimsV2, bool) {
	if !validStateTransitionPlanV2(verified.claims, verified.binding) {
		return stateTransitionPlanClaimsV2{}, false
	}
	expected, ok := stateTransitionPlanSealV2(verified.claims, verified.binding)
	if !ok || subtle.ConstantTimeCompare(expected[:], verified.seal[:]) != 1 {
		return stateTransitionPlanClaimsV2{}, false
	}
	return verified.claims, true
}

// deriveBundleAdvanceStatePlanV2 deterministically predicts the StateV5 anchor
// floor for one already composed bundle advance. It consumes the composition's
// protected context, not naked public Claims, and performs no durable write.
func deriveBundleAdvanceStatePlanV2(
	composition VerifiedBundleAdvanceCompositionV2,
	currentState string,
) (verifiedStateTransitionPlanV2, error) {
	context, ok := composition.protectedContextV2()
	if !ok {
		return verifiedStateTransitionPlanV2{}, failV2(FailureTrustV2)
	}
	delta := composition.claims
	if context.Operation != bundleAdvanceOperationV2 ||
		context.ConsumedChallengeSHA256 != delta.ConsumedChallengeSHA256 ||
		context.ConsumedChallengeExpiresAt != delta.ConsumedChallengeExpiresAt ||
		context.CompletedAt != delta.CompletedAt || context.ValidUntil != delta.ValidUntil ||
		context.HandoffValidUntil != delta.ConsumedChallengeExpiresAt ||
		context.HandoffAttestationSignedAt == "" ||
		context.HandoffVerifierBuildSHA256 != context.TrustDistributionVerifierBuildSHA256 ||
		!validDigestV2(context.HandoffReceiptArtifactSHA256) ||
		!validDigestV2(context.HandoffReceiptSelfSHA256) ||
		!validDigestV2(context.TrustReceiptSelfSHA256) ||
		context.HandoffReceiptArtifactSHA256 == context.HandoffReceiptSelfSHA256 {
		return verifiedStateTransitionPlanV2{}, failV2(FailureBindingV2)
	}
	claims := stateTransitionPlanClaimsV2{
		Operation:                    bundleAdvanceOperationV2,
		CurrentStateV5SHA256:         context.CurrentStateV5SHA256,
		HandoffReceiptArtifactSHA256: context.HandoffReceiptArtifactSHA256,
		HandoffAttestationSignedAt:   context.HandoffAttestationSignedAt,
		ConsumedChallengeSHA256:      delta.ConsumedChallengeSHA256,
		ConsumedChallengeExpiresAt:   delta.ConsumedChallengeExpiresAt,
		NextBundleSequence:           delta.NextBundleSequence,
		NextBundleSHA256:             delta.NextBundleSHA256,
		CompletedAt:                  delta.CompletedAt,
		ValidUntil:                   delta.ValidUntil,
	}
	return deriveStateTransitionPlanV2(claims, context.HandoffReceiptSelfSHA256, currentState)
}

// deriveRootRotationStatePlanV2 is the mutually exclusive root-rotation
// counterpart to deriveBundleAdvanceStatePlanV2. It also has no authority or
// persistence capability.
func deriveRootRotationStatePlanV2(
	composition VerifiedRootRotationCompositionV2,
	currentState string,
) (verifiedStateTransitionPlanV2, error) {
	context, ok := composition.protectedContextV2()
	if !ok {
		return verifiedStateTransitionPlanV2{}, failV2(FailureTrustV2)
	}
	delta := composition.claims
	if context.Operation != rootRotationOperationV2 ||
		context.ConsumedChallengeSHA256 != delta.ConsumedChallengeSHA256 ||
		context.ConsumedChallengeExpiresAt != delta.ConsumedChallengeExpiresAt ||
		context.CompletedAt != delta.CompletedAt || context.ValidUntil != delta.ValidUntil ||
		context.HandoffValidUntil != delta.ConsumedChallengeExpiresAt ||
		context.HandoffAttestationSignedAt == "" ||
		context.ExpectedNewRootSHA256 != delta.NewRootSHA256 ||
		!validDigestV2(context.HandoffReceiptArtifactSHA256) ||
		!validDigestV2(context.HandoffReceiptSelfSHA256) ||
		!validDigestV2(context.RotationReceiptSelfSHA256) ||
		!validDigestV2(context.ComposedReceiptSHA256) ||
		context.HandoffReceiptArtifactSHA256 == context.HandoffReceiptSelfSHA256 {
		return verifiedStateTransitionPlanV2{}, failV2(FailureBindingV2)
	}
	claims := stateTransitionPlanClaimsV2{
		Operation:                    rootRotationOperationV2,
		CurrentStateV5SHA256:         context.CurrentStateV5SHA256,
		HandoffReceiptArtifactSHA256: context.HandoffReceiptArtifactSHA256,
		HandoffAttestationSignedAt:   context.HandoffAttestationSignedAt,
		ConsumedChallengeSHA256:      delta.ConsumedChallengeSHA256,
		ConsumedChallengeExpiresAt:   delta.ConsumedChallengeExpiresAt,
		NewRootSHA256:                delta.NewRootSHA256,
		NextRotationSequence:         delta.NextRotationSequence,
		NextRotationSHA256:           delta.NextRotationSHA256,
		CompletedAt:                  delta.CompletedAt,
		ValidUntil:                   delta.ValidUntil,
	}
	return deriveStateTransitionPlanV2(claims, context.HandoffReceiptSelfSHA256, currentState)
}

func deriveStateTransitionPlanV2(
	claims stateTransitionPlanClaimsV2,
	handoffReceiptSelfSHA256 string,
	currentState string,
) (verifiedStateTransitionPlanV2, error) {
	if len(currentState) == 0 || len(currentState) > maximumEvidenceBytesV2 {
		return verifiedStateTransitionPlanV2{}, failV2(FailureInputV2)
	}
	if !validDigestV2(claims.CurrentStateV5SHA256) ||
		!validDigestV2(claims.HandoffReceiptArtifactSHA256) ||
		!validDigestV2(handoffReceiptSelfSHA256) ||
		claims.HandoffReceiptArtifactSHA256 == handoffReceiptSelfSHA256 {
		return verifiedStateTransitionPlanV2{}, failV2(FailureBindingV2)
	}
	currentRaw := []byte(currentState)
	if subtle.ConstantTimeCompare([]byte(shaHexV2(currentRaw)), []byte(claims.CurrentStateV5SHA256)) != 1 {
		return verifiedStateTransitionPlanV2{}, failV2(FailureTrustV2)
	}
	current, err := finalitytrustfloor.ParseCanonicalStateV5(currentRaw)
	if err != nil || !coherentTrustFloorV2(current) {
		return verifiedStateTransitionPlanV2{}, failV2(FailureCanonicalV2)
	}

	predicted, err := predictedStateTransitionV2(current, claims)
	if err != nil {
		return verifiedStateTransitionPlanV2{}, err
	}
	predictedFloor, err := finalitytrustfloor.AnchorFloorSHA256V5(predicted)
	if err != nil || !validDigestV2(predictedFloor) {
		return verifiedStateTransitionPlanV2{}, failV2(FailureInternalV2)
	}
	claims.NextAnchorEpoch = predicted.AnchorEpoch
	claims.NextAnchorFloorSHA256 = predictedFloor
	binding := stateTransitionPlanBindingV2{
		CurrentStateV5:             cloneStateTransitionStateV2(current),
		PredictedStateV5:           cloneStateTransitionStateV2(predicted),
		HandoffReceiptSelfSHA256:   handoffReceiptSelfSHA256,
		HandoffAttestationSignedAt: claims.HandoffAttestationSignedAt,
	}
	if !validStateTransitionPlanV2(claims, binding) {
		return verifiedStateTransitionPlanV2{}, failV2(FailureInternalV2)
	}
	seal, ok := stateTransitionPlanSealV2(claims, binding)
	if !ok {
		return verifiedStateTransitionPlanV2{}, failV2(FailureInternalV2)
	}
	return verifiedStateTransitionPlanV2{claims: claims, binding: binding, seal: seal}, nil
}

func predictedStateTransitionV2(
	current finalitytrustfloor.StateV5,
	claims stateTransitionPlanClaimsV2,
) (finalitytrustfloor.StateV5, error) {
	if current.PendingPrepareSHA256 != bundleAdvanceZeroDigestV2 {
		return finalitytrustfloor.StateV5{}, failV2(FailureBindingV2)
	}
	if current.AnchorEpoch == math.MaxUint64 {
		return finalitytrustfloor.StateV5{}, failV2(FailureRollbackV2)
	}
	if !validDigestV2(claims.ConsumedChallengeSHA256) {
		return finalitytrustfloor.StateV5{}, failV2(FailureBindingV2)
	}
	// Duplicate rejection deliberately precedes expiry pruning: an expired
	// ledger entry cannot be reused in the same exact current state.
	for _, consumed := range current.ConsumedHandoffs {
		if consumed.ChallengeSHA256 == claims.ConsumedChallengeSHA256 {
			return finalitytrustfloor.StateV5{}, failV2(FailureRollbackV2)
		}
	}
	// Replay-ledger retention uses only the authenticated attestation SignedAt.
	// CompletedAt remains a completion/freshness clock and cannot move this
	// historical cutoff forward.
	cutoff, cutoffOK := parseTimeV2(claims.HandoffAttestationSignedAt)
	completedAt, completedAtOK := parseTimeV2(claims.CompletedAt)
	expiresAt, expiresOK := parseTimeV2(claims.ConsumedChallengeExpiresAt)
	validUntil, validUntilOK := parseTimeV2(claims.ValidUntil)
	if !cutoffOK || !completedAtOK || !expiresOK || !validUntilOK {
		return finalitytrustfloor.StateV5{}, failV2(FailureBindingV2)
	}
	if cutoff.After(completedAt) ||
		!expiresAt.After(completedAt.Add(minimumValidityV2)) ||
		!validUntil.After(completedAt.Add(minimumValidityV2)) ||
		validUntil.After(expiresAt) {
		return finalitytrustfloor.StateV5{}, failV2(FailureTimeV2)
	}

	retained := make([]finalitytrustfloor.ConsumedHandoffV4, 0, len(current.ConsumedHandoffs)+1)
	for _, consumed := range current.ConsumedHandoffs {
		expires, ok := parseTimeV2(consumed.ExpiresAt)
		if !ok {
			return finalitytrustfloor.StateV5{}, failV2(FailureCanonicalV2)
		}
		// Equality is expired: retain only entries strictly after the sealed,
		// signature-authenticated attestation cutoff.
		if expires.After(cutoff) {
			retained = append(retained, consumed)
		}
	}
	retained = append(retained, finalitytrustfloor.ConsumedHandoffV4{
		ChallengeSHA256: claims.ConsumedChallengeSHA256,
		ExpiresAt:       claims.ConsumedChallengeExpiresAt,
	})
	if len(retained) > stateTransitionMaximumHandoffs {
		return finalitytrustfloor.StateV5{}, failV2(FailureBindingV2)
	}
	sort.Slice(retained, func(i, j int) bool {
		return retained[i].ChallengeSHA256 < retained[j].ChallengeSHA256
	})

	next := cloneStateTransitionStateV2(current)
	next.ConsumedHandoffs = retained
	next.AnchorEpoch = current.AnchorEpoch + 1
	switch claims.Operation {
	case bundleAdvanceOperationV2:
		if claims.NextBundleSequence <= current.MinimumBundleSequence ||
			!validDigestV2(claims.NextBundleSHA256) ||
			claims.NextBundleSHA256 == current.CurrentBundleSHA256 ||
			claims.NewRootSHA256 != "" || claims.NextRotationSequence != 0 || claims.NextRotationSHA256 != "" {
			return finalitytrustfloor.StateV5{}, failV2(FailureRollbackV2)
		}
		next.MinimumBundleSequence = claims.NextBundleSequence
		next.CurrentBundleSHA256 = claims.NextBundleSHA256
	case rootRotationOperationV2:
		if current.RotationSequence == math.MaxUint64 ||
			claims.NextRotationSequence != current.RotationSequence+1 ||
			!validDigestV2(claims.NewRootSHA256) || claims.NewRootSHA256 == current.RootSHA256 ||
			!validDigestV2(claims.NextRotationSHA256) || claims.NextRotationSHA256 == current.CurrentRotationSHA256 ||
			claims.NextBundleSequence != 0 || claims.NextBundleSHA256 != "" {
			return finalitytrustfloor.StateV5{}, failV2(FailureRollbackV2)
		}
		next.RootSHA256 = claims.NewRootSHA256
		next.RotationSequence = claims.NextRotationSequence
		next.CurrentRotationSHA256 = claims.NextRotationSHA256
	default:
		return finalitytrustfloor.StateV5{}, failV2(FailureBindingV2)
	}
	if _, err := finalitytrustfloor.CanonicalStateV5(next); err != nil {
		return finalitytrustfloor.StateV5{}, failV2(FailureCanonicalV2)
	}
	return next, nil
}

func validStateTransitionPlanV2(claims stateTransitionPlanClaimsV2, binding stateTransitionPlanBindingV2) bool {
	if !validDigestV2(claims.CurrentStateV5SHA256) ||
		!validDigestV2(claims.NextAnchorFloorSHA256) ||
		!validDigestV2(claims.HandoffReceiptArtifactSHA256) ||
		!validDigestV2(binding.HandoffReceiptSelfSHA256) ||
		claims.HandoffAttestationSignedAt != binding.HandoffAttestationSignedAt ||
		claims.HandoffReceiptArtifactSHA256 == binding.HandoffReceiptSelfSHA256 {
		return false
	}
	currentRaw, err := finalitytrustfloor.CanonicalStateV5(binding.CurrentStateV5)
	if err != nil || subtle.ConstantTimeCompare([]byte(shaHexV2(currentRaw)), []byte(claims.CurrentStateV5SHA256)) != 1 {
		return false
	}
	expected, err := predictedStateTransitionV2(binding.CurrentStateV5, claims)
	if err != nil || !stateTransitionStatesEqualV2(expected, binding.PredictedStateV5) ||
		claims.NextAnchorEpoch != expected.AnchorEpoch {
		return false
	}
	floor, err := finalitytrustfloor.AnchorFloorSHA256V5(binding.PredictedStateV5)
	return err == nil && subtle.ConstantTimeCompare([]byte(floor), []byte(claims.NextAnchorFloorSHA256)) == 1
}

func stateTransitionPlanSealV2(
	claims stateTransitionPlanClaimsV2,
	binding stateTransitionPlanBindingV2,
) ([sha256.Size]byte, bool) {
	payload, err := json.Marshal(struct {
		Claims  stateTransitionPlanClaimsV2  `json:"claims"`
		Binding stateTransitionPlanBindingV2 `json:"binding"`
	}{Claims: claims, Binding: binding})
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(stateTransitionPlanSealDomainV2))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(payload)
	var seal [sha256.Size]byte
	copy(seal[:], hasher.Sum(nil))
	return seal, true
}

func stateTransitionStatesEqualV2(a, b finalitytrustfloor.StateV5) bool {
	aRaw, aErr := finalitytrustfloor.CanonicalStateV5(a)
	bRaw, bErr := finalitytrustfloor.CanonicalStateV5(b)
	return aErr == nil && bErr == nil && bytes.Equal(aRaw, bRaw)
}

func cloneStateTransitionStateV2(value finalitytrustfloor.StateV5) finalitytrustfloor.StateV5 {
	value.RevokedTargets = append(make([]finalitytrustfloor.RevokedTargetV3, 0, len(value.RevokedTargets)), value.RevokedTargets...)
	value.ConsumedHandoffs = append(make([]finalitytrustfloor.ConsumedHandoffV4, 0, len(value.ConsumedHandoffs)), value.ConsumedHandoffs...)
	return value
}
