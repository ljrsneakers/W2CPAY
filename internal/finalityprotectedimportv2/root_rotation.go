package finalityprotectedimportv2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"math"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

const (
	verifiedRootRotationCompositionSealDomainV2 = "W2CPAY_FINALITY_PROTECTED_IMPORT_VERIFIED_ROOT_ROTATION_COMPOSITION_V2"
	rootRotationZeroDigestV2                    = "0000000000000000000000000000000000000000000000000000000000000000"
	rootRotationOperationV2                     = "commit-rotation"
)

// RootRotationCompositionAuthorityV2 is exact protected-runner input. Package
// bytes and untrusted callers may not choose any of these values.
type RootRotationCompositionAuthorityV2 struct {
	CurrentStateV5             string
	CurrentStateV5SHA256       string
	HandoffChallenge           string
	HandoffTrustStoreSHA256    string
	HandoffVerifierBuildSHA256 string
	ExpectedNewRootSHA256      string
}

// RootRotationCompositionClaimsV2 is deliberately only a scalar candidate
// delta. It is
// not a next StateV5, anchor transition, database mutation, import grant,
// release grant, deployment grant, or payment authority.
type RootRotationCompositionClaimsV2 struct {
	NewRootSHA256              string `json:"new_root_sha256"`
	NextRotationSequence       uint64 `json:"next_rotation_sequence"`
	NextRotationSHA256         string `json:"next_rotation_sha256"`
	ConsumedChallengeSHA256    string `json:"consumed_challenge_sha256"`
	ConsumedChallengeExpiresAt string `json:"consumed_challenge_expires_at"`
	CompletedAt                string `json:"completed_at"`
	ValidUntil                 string `json:"valid_until"`
}

type rootRotationCompositionBindingsV2 struct {
	CurrentStateV5SHA256         string `json:"current_state_v5_sha256"`
	Operation                    string `json:"operation"`
	HandoffTrustStoreSHA256      string `json:"handoff_trust_store_sha256"`
	HandoffVerifierBuildSHA256   string `json:"handoff_verifier_build_sha256"`
	ExpectedNewRootSHA256        string `json:"expected_new_root_sha256"`
	HandoffReceiptArtifactSHA256 string `json:"handoff_receipt_artifact_sha256"`
	HandoffReceiptSelfSHA256     string `json:"handoff_receipt_self_sha256"`
	RotationReceiptSelfSHA256    string `json:"rotation_receipt_self_sha256"`
	ComposedReceiptSHA256        string `json:"composed_receipt_sha256"`
	HandoffAttestationSignedAt   string `json:"handoff_attestation_signed_at"`
	ConsumedChallengeSHA256      string `json:"consumed_challenge_sha256"`
	ConsumedChallengeExpiresAt   string `json:"consumed_challenge_expires_at"`
	HandoffVerifiedAt            string `json:"handoff_verified_at"`
	RotationVerifiedAt           string `json:"rotation_verified_at"`
	CompletedAt                  string `json:"completed_at"`
	ValidUntil                   string `json:"valid_until"`
	HandoffValidUntil            string `json:"handoff_valid_until"`
	RotationValidUntil           string `json:"rotation_valid_until"`
}

// VerifiedRootRotationCompositionV2 is mutation-resistant evidence of a
// completed composition check. Its private seal does not confer authority.
type VerifiedRootRotationCompositionV2 struct {
	claims  RootRotationCompositionClaimsV2
	binding rootRotationCompositionBindingsV2
	seal    [sha256.Size]byte
}

// Claims returns a copy of the scalar candidate delta only while the private
// composition seal remains valid. The result still confers no authority.
func (verified VerifiedRootRotationCompositionV2) Claims() (RootRotationCompositionClaimsV2, bool) {
	expected, ok := rootRotationCompositionSealV2(verified.claims, verified.binding)
	if !ok || subtle.ConstantTimeCompare(expected[:], verified.seal[:]) != 1 {
		return RootRotationCompositionClaimsV2{}, false
	}
	return verified.claims, true
}

// protectedContextV2 returns a copy of the structured private binding only
// after revalidating the same complete claims-and-binding seal as Claims. It
// remains unexported for a future same-package Anchor/plan implementation.
func (verified VerifiedRootRotationCompositionV2) protectedContextV2() (rootRotationCompositionBindingsV2, bool) {
	expected, ok := rootRotationCompositionSealV2(verified.claims, verified.binding)
	if !ok || subtle.ConstantTimeCompare(expected[:], verified.seal[:]) != 1 {
		return rootRotationCompositionBindingsV2{}, false
	}
	return verified.binding, true
}

// VerifyRootRotationCompositionV2 composes already sealed Handoff and
// dual-threshold TrustRotation proofs against one exact finalized StateV5.
// It performs no write and intentionally cannot construct the next StateV5.
func VerifyRootRotationCompositionV2(handoff VerifiedHandoffV2, rotation VerifiedTrustRotationV2, authority RootRotationCompositionAuthorityV2, completedNow time.Time) (VerifiedRootRotationCompositionV2, error) {
	if len(authority.CurrentStateV5) == 0 || len(authority.CurrentStateV5) > maximumEvidenceBytesV2 ||
		len(authority.HandoffChallenge) == 0 || len(authority.HandoffChallenge) > maximumEvidenceBytesV2 ||
		!validTrustRotationDigestV2(authority.CurrentStateV5SHA256) ||
		!validTrustRotationDigestV2(authority.HandoffTrustStoreSHA256) ||
		!validTrustRotationDigestV2(authority.HandoffVerifierBuildSHA256) ||
		!validTrustRotationDigestV2(authority.ExpectedNewRootSHA256) || completedNow.IsZero() {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureInputV2)
	}
	handoffClaims, handoffOK := handoff.Claims()
	rotationClaims, rotationOK := rotation.Claims()
	if !handoffOK || !rotationOK {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureTrustV2)
	}
	completedNow = completedNow.UTC().Truncate(time.Microsecond)
	stateRaw := []byte(authority.CurrentStateV5)
	if subtle.ConstantTimeCompare([]byte(shaHexV2(stateRaw)), []byte(authority.CurrentStateV5SHA256)) != 1 {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureTrustV2)
	}
	state, err := finalitytrustfloor.ParseCanonicalStateV5(stateRaw)
	if err != nil || !coherentTrustFloorV2(state) {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureCanonicalV2)
	}
	if state.PendingPrepareSHA256 != rootRotationZeroDigestV2 {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureBindingV2)
	}
	challenge, err := finalityhandoff.ParseCanonicalChallengeV1([]byte(authority.HandoffChallenge))
	if err != nil {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureCanonicalV2)
	}
	challengeSHA256 := shaHexV2([]byte(authority.HandoffChallenge))
	if subtle.ConstantTimeCompare([]byte(challengeSHA256), []byte(handoffClaims.ChallengeSHA256)) != 1 ||
		challenge.Operation != rootRotationOperationV2 {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureBindingV2)
	}
	if rootRotationChallengeConsumedV2(state.ConsumedHandoffs, challengeSHA256) {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureRollbackV2)
	}
	if containsTrustRotationRevokedTargetV2(state.RevokedTargets, finalitytrustfloor.RevokedTargetV3{
		Kind: "ROOT_KEY", Value: handoffClaims.KeyID,
	}) {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureTrustV2)
	}
	revoked, coherent := rootRotationCompositionRevokedV2(state, rotationClaims, authority.HandoffVerifierBuildSHA256)
	if !coherent {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureInternalV2)
	}
	if revoked {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureTrustV2)
	}
	if handoffClaims.Operation != rootRotationOperationV2 ||
		challenge.ExpectedFloorSHA256 != authority.CurrentStateV5SHA256 ||
		handoffClaims.ExpectedFloorSHA256 != authority.CurrentStateV5SHA256 ||
		rotationClaims.TrustFloorStateSHA256 != authority.CurrentStateV5SHA256 ||
		handoffClaims.TrustStoreSHA256 != authority.HandoffTrustStoreSHA256 ||
		handoffClaims.ComposedReceiptSHA256 != rotationClaims.ReceiptArtifactSHA256 ||
		handoffClaims.VerifierBuildSHA256 != authority.HandoffVerifierBuildSHA256 ||
		rotationClaims.ProtectedVerifierBuildSHA256 != authority.HandoffVerifierBuildSHA256 ||
		rotationClaims.OldRootSHA256 != state.RootSHA256 ||
		rotationClaims.NewRootSHA256 != authority.ExpectedNewRootSHA256 ||
		rotationClaims.CurrentBundleSHA256 != state.CurrentBundleSHA256 ||
		rotationClaims.MinimumBundleSequence != state.MinimumBundleSequence ||
		rotationClaims.PreviousRotationSHA256 != state.CurrentRotationSHA256 ||
		state.RotationSequence == math.MaxUint64 || rotationClaims.RotationSequence != state.RotationSequence+1 ||
		rotationClaims.RevocationSequence != state.RevocationSequence ||
		rotationClaims.CurrentRevocationSHA256 != state.CurrentRevocationSHA256 {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureBindingV2)
	}
	handoffSignedAt, handoffSignedOK := parseTimeV2(handoffClaims.AttestationSignedAt)
	handoffVerifiedAt, handoffVerifiedOK := parseTimeV2(handoffClaims.VerifiedAt)
	rotationVerifiedAt, rotationVerifiedOK := parseTimeV2(rotationClaims.VerifiedAt)
	handoffValidUntil, handoffValidOK := parseTimeV2(handoffClaims.ValidUntil)
	rotationValidUntil, rotationValidOK := parseTimeV2(rotationClaims.ValidUntil)
	if !handoffSignedOK || !handoffVerifiedOK || !rotationVerifiedOK || !handoffValidOK || !rotationValidOK {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureInternalV2)
	}
	if handoffSignedAt.After(handoffVerifiedAt) || completedNow.Before(handoffVerifiedAt) || completedNow.Before(rotationVerifiedAt) ||
		!handoffValidUntil.After(completedNow.Add(minimumValidityV2)) ||
		!rotationValidUntil.After(completedNow.Add(minimumValidityV2)) {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureTimeV2)
	}
	validUntil := handoffValidUntil
	if rotationValidUntil.Before(validUntil) {
		validUntil = rotationValidUntil
	}
	claims := RootRotationCompositionClaimsV2{
		NewRootSHA256:              rotationClaims.NewRootSHA256,
		NextRotationSequence:       rotationClaims.RotationSequence,
		NextRotationSHA256:         rotationClaims.RotationArtifactSHA256,
		ConsumedChallengeSHA256:    handoffClaims.ChallengeSHA256,
		ConsumedChallengeExpiresAt: handoffClaims.ValidUntil,
		CompletedAt:                completedNow.Format(canonicalLayoutV2),
		ValidUntil:                 validUntil.Format(canonicalLayoutV2),
	}
	binding := rootRotationCompositionBindingsV2{
		CurrentStateV5SHA256:         authority.CurrentStateV5SHA256,
		Operation:                    rootRotationOperationV2,
		HandoffTrustStoreSHA256:      authority.HandoffTrustStoreSHA256,
		HandoffVerifierBuildSHA256:   authority.HandoffVerifierBuildSHA256,
		ExpectedNewRootSHA256:        authority.ExpectedNewRootSHA256,
		HandoffReceiptArtifactSHA256: handoffClaims.ReceiptArtifactSHA256,
		HandoffReceiptSelfSHA256:     handoffClaims.ReceiptSelfSHA256,
		RotationReceiptSelfSHA256:    rotationClaims.ReceiptSelfSHA256,
		ComposedReceiptSHA256:        handoffClaims.ComposedReceiptSHA256,
		HandoffAttestationSignedAt:   handoffClaims.AttestationSignedAt,
		ConsumedChallengeSHA256:      claims.ConsumedChallengeSHA256,
		ConsumedChallengeExpiresAt:   claims.ConsumedChallengeExpiresAt,
		HandoffVerifiedAt:            handoffClaims.VerifiedAt,
		RotationVerifiedAt:           rotationClaims.VerifiedAt,
		CompletedAt:                  claims.CompletedAt,
		ValidUntil:                   claims.ValidUntil,
		HandoffValidUntil:            handoffClaims.ValidUntil,
		RotationValidUntil:           rotationClaims.ValidUntil,
	}
	seal, ok := rootRotationCompositionSealV2(claims, binding)
	if !ok {
		return VerifiedRootRotationCompositionV2{}, failV2(FailureInternalV2)
	}
	return VerifiedRootRotationCompositionV2{claims: claims, binding: binding, seal: seal}, nil
}

func rootRotationChallengeConsumedV2(consumed []finalitytrustfloor.ConsumedHandoffV4, challengeSHA256 string) bool {
	for _, item := range consumed {
		if item.ChallengeSHA256 == challengeSHA256 {
			return true
		}
	}
	return false
}

func rootRotationCompositionRevokedV2(state finalitytrustfloor.StateV5, rotation TrustRotationClaimsV2, build string) (bool, bool) {
	for _, target := range []finalitytrustfloor.RevokedTargetV3{
		{Kind: "ROOT", Value: rotation.OldRootSHA256},
		{Kind: "ROOT", Value: rotation.NewRootSHA256},
		{Kind: "TRUST_BUNDLE", Value: rotation.CurrentBundleSHA256},
		{Kind: "VERIFIER_BUILD", Value: build},
	} {
		if containsTrustRotationRevokedTargetV2(state.RevokedTargets, target) {
			return true, true
		}
	}
	// A normal rotation may remove a revoked, unused old key. Frozen V3
	// policy therefore checks only old keys that actually signed, while every
	// key in the newly activated root must remain unrevoked.
	oldKeys, oldOK := parseRootRotationKeyIDsV2(rotation.OldSignerKeyIDsJSON)
	newKeys, newOK := parseRootRotationKeyIDsV2(rotation.NewRootKeyIDsJSON)
	if !oldOK || !newOK {
		return false, false
	}
	for _, keyID := range append(oldKeys, newKeys...) {
		if containsTrustRotationRevokedTargetV2(state.RevokedTargets, finalitytrustfloor.RevokedTargetV3{Kind: "ROOT_KEY", Value: keyID}) {
			return true, true
		}
	}
	return false, true
}

func parseRootRotationKeyIDsV2(raw string) ([]string, bool) {
	var values []string
	if json.Unmarshal([]byte(raw), &values) != nil || len(values) == 0 {
		return nil, false
	}
	canonical, err := json.Marshal(values)
	if err != nil || string(canonical) != raw {
		return nil, false
	}
	for index, value := range values {
		if value == "" || (index > 0 && values[index-1] >= value) {
			return nil, false
		}
	}
	return values, true
}

func rootRotationCompositionSealV2(claims RootRotationCompositionClaimsV2, binding rootRotationCompositionBindingsV2) ([sha256.Size]byte, bool) {
	payload, err := json.Marshal(struct {
		Claims   RootRotationCompositionClaimsV2   `json:"claims"`
		Bindings rootRotationCompositionBindingsV2 `json:"bindings"`
	}{Claims: claims, Bindings: binding})
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(verifiedRootRotationCompositionSealDomainV2))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(payload)
	var seal [sha256.Size]byte
	copy(seal[:], hasher.Sum(nil))
	return seal, true
}
