package finalityprotectedimportv2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
)

const (
	bundleAdvanceCompositionSealDomainV2 = "W2CPAY_FINALITY_PROTECTED_IMPORT_BUNDLE_ADVANCE_COMPOSITION_V2"
	bundleAdvanceOperationV2             = "commit-bundle"
	bundleAdvanceZeroDigestV2            = "0000000000000000000000000000000000000000000000000000000000000000"
)

// BundleAdvanceCompositionAuthorityV2 is immutable protected-runner input.
// Package-selected bytes must never choose any of these pins.
type BundleAdvanceCompositionAuthorityV2 struct {
	CurrentStateV5                       string
	CurrentStateV5SHA256                 string
	HandoffChallenge                     string
	HandoffTrustStoreSHA256              string
	HandoffVerifierBuildSHA256           string
	ObserverManifestSHA256               string
	TrustDistributionVerifierBuildSHA256 string
}

// BundleAdvanceCompositionClaimsV2 contains only the scalar delta that a
// future, separate one-shot authority boundary may consume. It neither builds
// a next StateV5 nor authorizes an anchor, database, filesystem, or payment
// effect. ConsumedChallengeExpiresAt is the verified Handoff ValidUntil used
// for replay-ledger retention, not a newly selected expiry.
type BundleAdvanceCompositionClaimsV2 struct {
	NextBundleSequence         uint64 `json:"next_bundle_sequence"`
	NextBundleSHA256           string `json:"next_bundle_sha256"`
	ConsumedChallengeSHA256    string `json:"consumed_challenge_sha256"`
	ConsumedChallengeExpiresAt string `json:"consumed_challenge_expires_at"`
	CompletedAt                string `json:"completed_at"`
	ValidUntil                 string `json:"valid_until"`
}

// bundleAdvanceCompositionContextV2 is the sealed, private composition
// context retained for a future same-package Anchor/plan step. It is separate
// from the public scalar claims because none of these values independently
// confer authority. Duplicate completion/challenge fields deliberately bind
// the future context view to the exact public delta returned by Claims.
type bundleAdvanceCompositionContextV2 struct {
	CurrentStateV5SHA256                 string `json:"current_state_v5_sha256"`
	Operation                            string `json:"operation"`
	HandoffTrustStoreSHA256              string `json:"handoff_trust_store_sha256"`
	HandoffVerifierBuildSHA256           string `json:"handoff_verifier_build_sha256"`
	ObserverManifestSHA256               string `json:"observer_manifest_sha256"`
	TrustDistributionVerifierBuildSHA256 string `json:"trust_distribution_verifier_build_sha256"`
	HandoffReceiptArtifactSHA256         string `json:"handoff_receipt_artifact_sha256"`
	HandoffReceiptSelfSHA256             string `json:"handoff_receipt_self_sha256"`
	TrustReceiptSelfSHA256               string `json:"trust_receipt_self_sha256"`
	HandoffAttestationSignedAt           string `json:"handoff_attestation_signed_at"`
	HandoffVerifiedAt                    string `json:"handoff_verified_at"`
	TrustVerifiedAt                      string `json:"trust_verified_at"`
	HandoffValidUntil                    string `json:"handoff_valid_until"`
	TrustValidUntil                      string `json:"trust_valid_until"`
	ConsumedChallengeSHA256              string `json:"consumed_challenge_sha256"`
	ConsumedChallengeExpiresAt           string `json:"consumed_challenge_expires_at"`
	CompletedAt                          string `json:"completed_at"`
	ValidUntil                           string `json:"valid_until"`
}

// VerifiedBundleAdvanceCompositionV2 is a sealed consistency result only. Its
// private structured context also commits to the protected current-state and
// verifier pins without exposing raw authority material as delta claims.
type VerifiedBundleAdvanceCompositionV2 struct {
	claims  BundleAdvanceCompositionClaimsV2
	context bundleAdvanceCompositionContextV2
	seal    [sha256.Size]byte
}

// Claims returns a copy only if both the scalar delta and its private protected
// context remain intact. The returned value is not authorization.
func (verified VerifiedBundleAdvanceCompositionV2) Claims() (BundleAdvanceCompositionClaimsV2, bool) {
	expected, ok := bundleAdvanceCompositionSealV2(verified.claims, verified.context)
	if !ok || subtle.ConstantTimeCompare(expected[:], verified.seal[:]) != 1 {
		return BundleAdvanceCompositionClaimsV2{}, false
	}
	return verified.claims, true
}

// protectedContextV2 returns a copy of the structured private context only
// while the same seal checked by Claims remains valid. It is intentionally
// unexported for a future same-package Anchor/plan implementation.
func (verified VerifiedBundleAdvanceCompositionV2) protectedContextV2() (bundleAdvanceCompositionContextV2, bool) {
	expected, ok := bundleAdvanceCompositionSealV2(verified.claims, verified.context)
	if !ok || subtle.ConstantTimeCompare(expected[:], verified.seal[:]) != 1 {
		return bundleAdvanceCompositionContextV2{}, false
	}
	return verified.context, true
}

// VerifyBundleAdvanceCompositionV2 proves that independently verified Handoff
// and Trust Distribution results describe one commit-bundle delta from the
// exact finalized protected StateV5. It deliberately does not construct the
// next state, an anchor transition, a database projection, or import authority.
func VerifyBundleAdvanceCompositionV2(
	handoffProof VerifiedHandoffV2,
	trustProof VerifiedTrustDistributionV2,
	authority BundleAdvanceCompositionAuthorityV2,
	completedNow time.Time,
) (VerifiedBundleAdvanceCompositionV2, error) {
	if len(authority.CurrentStateV5) == 0 || len(authority.CurrentStateV5) > maximumEvidenceBytesV2 ||
		len(authority.HandoffChallenge) == 0 || len(authority.HandoffChallenge) > maximumEvidenceBytesV2 ||
		!validDigestV2(authority.CurrentStateV5SHA256) ||
		!validDigestV2(authority.HandoffTrustStoreSHA256) ||
		!validDigestV2(authority.HandoffVerifierBuildSHA256) ||
		!validDigestV2(authority.ObserverManifestSHA256) ||
		!validDigestV2(authority.TrustDistributionVerifierBuildSHA256) || completedNow.IsZero() {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureInputV2)
	}

	handoff, handoffOK := handoffProof.Claims()
	trust, trustOK := trustProof.Claims()
	if !handoffOK || !trustOK {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureTrustV2)
	}

	stateRaw := []byte(authority.CurrentStateV5)
	if subtle.ConstantTimeCompare([]byte(shaHexV2(stateRaw)), []byte(authority.CurrentStateV5SHA256)) != 1 {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureTrustV2)
	}
	state, err := finalitytrustfloor.ParseCanonicalStateV5(stateRaw)
	if err != nil || !coherentTrustFloorV2(state) {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureCanonicalV2)
	}
	if state.PendingPrepareSHA256 != bundleAdvanceZeroDigestV2 {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureBindingV2)
	}

	challengeRaw := []byte(authority.HandoffChallenge)
	challenge, err := finalityhandoff.ParseCanonicalChallengeV1(challengeRaw)
	if err != nil {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureCanonicalV2)
	}
	challengeSHA256 := shaHexV2(challengeRaw)
	if consumedChallengeV2(state, challengeSHA256) {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureRollbackV2)
	}
	if containsRevokedTargetV2(state.RevokedTargets, finalitytrustfloor.RevokedTargetV3{
		Kind: "VERIFIER_BUILD", Value: handoff.VerifierBuildSHA256,
	}) || containsRevokedTargetV2(state.RevokedTargets, finalitytrustfloor.RevokedTargetV3{
		Kind: "ROOT_KEY", Value: handoff.KeyID,
	}) {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureTrustV2)
	}

	if handoff.Operation != bundleAdvanceOperationV2 || challenge.Operation != bundleAdvanceOperationV2 ||
		handoff.ExpectedFloorSHA256 != authority.CurrentStateV5SHA256 ||
		challenge.ExpectedFloorSHA256 != authority.CurrentStateV5SHA256 ||
		handoff.ChallengeSHA256 != challengeSHA256 ||
		handoff.TrustStoreSHA256 != authority.HandoffTrustStoreSHA256 ||
		handoff.VerifierBuildSHA256 != authority.HandoffVerifierBuildSHA256 ||
		handoff.VerifierBuildSHA256 != trust.VerifierBuildSHA256 ||
		handoff.ComposedReceiptSHA256 != trust.ReceiptArtifactSHA256 ||
		trust.TrustFloorStateSHA256 != authority.CurrentStateV5SHA256 ||
		trust.RootSHA256 != state.RootSHA256 ||
		trust.AuthorityMinimumSequence != state.MinimumBundleSequence ||
		trust.PreviousBundleSHA256 != state.CurrentBundleSHA256 ||
		trust.RevocationSequence != state.RevocationSequence ||
		trust.CurrentRevocationSHA256 != state.CurrentRevocationSHA256 ||
		trust.ObserverManifestSHA256 != authority.ObserverManifestSHA256 ||
		trust.VerifierBuildSHA256 != authority.TrustDistributionVerifierBuildSHA256 {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureBindingV2)
	}
	if trust.Sequence <= state.MinimumBundleSequence || trust.BundleSHA256 == state.CurrentBundleSHA256 ||
		!validDigestV2(trust.BundleSHA256) {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureRollbackV2)
	}

	completedNow = completedNow.UTC().Truncate(time.Microsecond)
	handoffSignedAt, handoffSignedOK := parseTimeV2(handoff.AttestationSignedAt)
	handoffVerifiedAt, handoffVerifiedOK := parseTimeV2(handoff.VerifiedAt)
	trustVerifiedAt, trustVerifiedOK := parseTimeV2(trust.VerifiedAt)
	handoffValidUntil, handoffValidOK := parseTimeV2(handoff.ValidUntil)
	trustValidUntil, trustValidOK := parseTimeV2(trust.ValidUntil)
	if !handoffSignedOK || !handoffVerifiedOK || !trustVerifiedOK || !handoffValidOK || !trustValidOK {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureTrustV2)
	}
	if handoffSignedAt.After(handoffVerifiedAt) || completedNow.Before(handoffVerifiedAt) || completedNow.Before(trustVerifiedAt) ||
		!handoffValidUntil.After(completedNow.Add(minimumValidityV2)) ||
		!trustValidUntil.After(completedNow.Add(minimumValidityV2)) {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureTimeV2)
	}
	validUntil := handoffValidUntil
	if trustValidUntil.Before(validUntil) {
		validUntil = trustValidUntil
	}

	claims := BundleAdvanceCompositionClaimsV2{
		NextBundleSequence:         trust.Sequence,
		NextBundleSHA256:           trust.BundleSHA256,
		ConsumedChallengeSHA256:    challengeSHA256,
		ConsumedChallengeExpiresAt: handoff.ValidUntil,
		CompletedAt:                completedNow.Format(canonicalLayoutV2),
		ValidUntil:                 validUntil.Format(canonicalLayoutV2),
	}
	context := bundleAdvanceCompositionContextV2{
		CurrentStateV5SHA256:                 authority.CurrentStateV5SHA256,
		Operation:                            bundleAdvanceOperationV2,
		HandoffTrustStoreSHA256:              authority.HandoffTrustStoreSHA256,
		HandoffVerifierBuildSHA256:           authority.HandoffVerifierBuildSHA256,
		ObserverManifestSHA256:               authority.ObserverManifestSHA256,
		TrustDistributionVerifierBuildSHA256: authority.TrustDistributionVerifierBuildSHA256,
		HandoffReceiptArtifactSHA256:         handoff.ReceiptArtifactSHA256,
		HandoffReceiptSelfSHA256:             handoff.ReceiptSelfSHA256,
		TrustReceiptSelfSHA256:               trust.ReceiptSelfSHA256,
		HandoffAttestationSignedAt:           handoff.AttestationSignedAt,
		HandoffVerifiedAt:                    handoff.VerifiedAt,
		TrustVerifiedAt:                      trust.VerifiedAt,
		HandoffValidUntil:                    handoff.ValidUntil,
		TrustValidUntil:                      trust.ValidUntil,
		ConsumedChallengeSHA256:              claims.ConsumedChallengeSHA256,
		ConsumedChallengeExpiresAt:           claims.ConsumedChallengeExpiresAt,
		CompletedAt:                          claims.CompletedAt,
		ValidUntil:                           claims.ValidUntil,
	}
	seal, ok := bundleAdvanceCompositionSealV2(claims, context)
	if !ok {
		return VerifiedBundleAdvanceCompositionV2{}, failV2(FailureInternalV2)
	}
	return VerifiedBundleAdvanceCompositionV2{claims: claims, context: context, seal: seal}, nil
}

func consumedChallengeV2(state finalitytrustfloor.StateV5, challengeSHA256 string) bool {
	for _, consumed := range state.ConsumedHandoffs {
		if consumed.ChallengeSHA256 == challengeSHA256 {
			return true
		}
	}
	return false
}

func bundleAdvanceCompositionSealV2(claims BundleAdvanceCompositionClaimsV2, context bundleAdvanceCompositionContextV2) ([sha256.Size]byte, bool) {
	payload, err := json.Marshal(struct {
		Claims  BundleAdvanceCompositionClaimsV2  `json:"claims"`
		Context bundleAdvanceCompositionContextV2 `json:"context"`
	}{Claims: claims, Context: context})
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(bundleAdvanceCompositionSealDomainV2))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(payload)
	var seal [sha256.Size]byte
	copy(seal[:], hasher.Sum(nil))
	return seal, true
}
