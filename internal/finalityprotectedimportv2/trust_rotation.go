package finalityprotectedimportv2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrust"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustrotation"
)

const verifiedTrustRotationSealDomainV2 = "W2CPAY_FINALITY_PROTECTED_IMPORT_VERIFIED_TRUST_ROTATION_V2"

// TrustRotationEvidenceV2 carries exact immutable canonical documents. A
// future PackageV2 envelope must bind these same bytes before using the proof.
type TrustRotationEvidenceV2 struct {
	OldRoot  string
	NewRoot  string
	Envelope string
	Receipt  string
}

// TrustRotationAuthorityV2 is supplied by the protected runner. The rotation
// envelope signs the new root but has no verifier-build member. The protected
// build is therefore sealed only for mandatory cross-binding to a real Handoff
// proof; this primitive alone does not prove executable identity.
type TrustRotationAuthorityV2 struct {
	TrustFloorState              string
	TrustFloorStateSHA256        string
	ExpectedNewRootSHA256        string
	ProtectedVerifierBuildSHA256 string
}

// TrustRotationClaimsV2 contains scalar/string values from real dual-threshold
// verification plus explicitly named protected-policy bindings. Signer and
// root-key sets use canonical JSON strings so callers cannot mutate an alias.
type TrustRotationClaimsV2 struct {
	TrustFloorStateSHA256        string `json:"trust_floor_state_sha256"`
	RevocationSequence           uint64 `json:"revocation_sequence"`
	CurrentRevocationSHA256      string `json:"current_revocation_sha256"`
	RotationArtifactSHA256       string `json:"rotation_artifact_sha256"`
	ReceiptArtifactSHA256        string `json:"receipt_artifact_sha256"`
	ReceiptSelfSHA256            string `json:"receipt_self_sha256"`
	RotationSequence             uint64 `json:"rotation_sequence"`
	PreviousRotationSHA256       string `json:"previous_rotation_sha256"`
	OldRootSHA256                string `json:"old_root_sha256"`
	NewRootSHA256                string `json:"new_root_sha256"`
	CurrentBundleSHA256          string `json:"current_bundle_sha256"`
	MinimumBundleSequence        uint64 `json:"minimum_bundle_sequence"`
	ProtectedVerifierBuildSHA256 string `json:"protected_verifier_build_sha256"`
	OldSignerKeyIDsJSON          string `json:"old_signer_key_ids_json"`
	NewSignerKeyIDsJSON          string `json:"new_signer_key_ids_json"`
	OldRootKeyIDsJSON            string `json:"old_root_key_ids_json"`
	NewRootKeyIDsJSON            string `json:"new_root_key_ids_json"`
	EffectiveAt                  string `json:"effective_at"`
	VerifiedAt                   string `json:"verified_at"`
	ValidUntil                   string `json:"valid_until"`
}

// VerifiedTrustRotationV2 is a mutation-resistant proof, not import, durable
// write, deployment, release, or payment authority. A future one-shot PackageV2
// verifier must consume it together with every other protected proof.
type VerifiedTrustRotationV2 struct {
	claims TrustRotationClaimsV2
	seal   [sha256.Size]byte
}

// Claims returns a copy only while the private proof seal remains valid. The
// returned claims are evidence and confer no authority by themselves.
func (verified VerifiedTrustRotationV2) Claims() (TrustRotationClaimsV2, bool) {
	expected, ok := trustRotationSealV2(verified.claims)
	if !ok || subtle.ConstantTimeCompare(expected[:], verified.seal[:]) != 1 {
		return TrustRotationClaimsV2{}, false
	}
	return verified.claims, true
}

// VerifyTrustRotationV2 replays finalitytrustrotation.Verify against an exact
// protected StateV5, requires byte-identical derived receipt evidence, checks
// every relevant cumulative revocation, and returns a sealed non-authorizing
// proof.
func VerifyTrustRotationV2(evidence TrustRotationEvidenceV2, authority TrustRotationAuthorityV2, now time.Time) (VerifiedTrustRotationV2, error) {
	if len(evidence.OldRoot) == 0 || len(evidence.OldRoot) > maximumEvidenceBytesV2 ||
		len(evidence.NewRoot) == 0 || len(evidence.NewRoot) > maximumEvidenceBytesV2 ||
		len(evidence.Envelope) == 0 || len(evidence.Envelope) > maximumEvidenceBytesV2 ||
		len(evidence.Receipt) == 0 || len(evidence.Receipt) > maximumEvidenceBytesV2 ||
		len(authority.TrustFloorState) == 0 || len(authority.TrustFloorState) > maximumEvidenceBytesV2 ||
		!validTrustRotationDigestV2(authority.TrustFloorStateSHA256) ||
		!validTrustRotationDigestV2(authority.ExpectedNewRootSHA256) ||
		!validTrustRotationDigestV2(authority.ProtectedVerifierBuildSHA256) || now.IsZero() {
		return VerifiedTrustRotationV2{}, failV2(FailureInputV2)
	}
	now = now.UTC().Truncate(time.Microsecond)
	if subtle.ConstantTimeCompare(
		[]byte(shaHexV2([]byte(authority.TrustFloorState))),
		[]byte(authority.TrustFloorStateSHA256),
	) != 1 {
		return VerifiedTrustRotationV2{}, failV2(FailureTrustV2)
	}
	floor, err := finalitytrustfloor.ParseCanonicalStateV5([]byte(authority.TrustFloorState))
	if err != nil || !coherentTrustRotationFloorV2(floor) {
		return VerifiedTrustRotationV2{}, failV2(FailureTrustV2)
	}
	if subtle.ConstantTimeCompare(
		[]byte(shaHexV2([]byte(evidence.NewRoot))),
		[]byte(authority.ExpectedNewRootSHA256),
	) != 1 {
		return VerifiedTrustRotationV2{}, failV2(FailureTrustV2)
	}

	derived, err := finalitytrustrotation.Verify(
		[]byte(evidence.OldRoot),
		floor.RootSHA256,
		[]byte(evidence.NewRoot),
		[]byte(evidence.Envelope),
		finalitytrustrotation.FloorV1{
			RootSHA256:            floor.RootSHA256,
			MinimumBundleSequence: floor.MinimumBundleSequence,
			CurrentBundleSHA256:   floor.CurrentBundleSHA256,
			RotationSequence:      floor.RotationSequence,
			CurrentRotationSHA256: floor.CurrentRotationSHA256,
		},
		now,
	)
	if err != nil {
		return VerifiedTrustRotationV2{}, mapTrustRotationFailureV2(err)
	}
	if derived.NewRootSHA256 != authority.ExpectedNewRootSHA256 {
		return VerifiedTrustRotationV2{}, failV2(FailureBindingV2)
	}
	derivedRaw, err := finalitytrustrotation.CanonicalReceiptV1(derived)
	if err != nil {
		return VerifiedTrustRotationV2{}, failV2(FailureInternalV2)
	}
	if string(derivedRaw) != evidence.Receipt {
		return VerifiedTrustRotationV2{}, failV2(FailureBindingV2)
	}

	oldRoot, err := finalitytrust.ParseCanonicalRootV1([]byte(evidence.OldRoot))
	if err != nil {
		return VerifiedTrustRotationV2{}, failV2(FailureInternalV2)
	}
	newRoot, err := finalitytrust.ParseCanonicalRootV1([]byte(evidence.NewRoot))
	if err != nil {
		return VerifiedTrustRotationV2{}, failV2(FailureInternalV2)
	}
	if trustRotationRevokedV2(floor.RevokedTargets, derived, authority.ProtectedVerifierBuildSHA256, newRoot) {
		return VerifiedTrustRotationV2{}, failV2(FailureTrustV2)
	}
	validUntil, ok := parseTimeV2(derived.ExpiresAt)
	if !ok {
		return VerifiedTrustRotationV2{}, failV2(FailureInternalV2)
	}
	if !validUntil.After(now.Add(minimumValidityV2)) {
		return VerifiedTrustRotationV2{}, failV2(FailureTimeV2)
	}

	oldSignerIDs, ok := canonicalTrustRotationStringsV2(derived.OldSignerKeyIDs)
	if !ok {
		return VerifiedTrustRotationV2{}, failV2(FailureInternalV2)
	}
	newSignerIDs, ok := canonicalTrustRotationStringsV2(derived.NewSignerKeyIDs)
	if !ok {
		return VerifiedTrustRotationV2{}, failV2(FailureInternalV2)
	}
	oldRootKeyIDs, ok := trustRotationRootKeyIDsJSONV2(oldRoot)
	if !ok {
		return VerifiedTrustRotationV2{}, failV2(FailureInternalV2)
	}
	newRootKeyIDs, ok := trustRotationRootKeyIDsJSONV2(newRoot)
	if !ok {
		return VerifiedTrustRotationV2{}, failV2(FailureInternalV2)
	}
	claims := TrustRotationClaimsV2{
		TrustFloorStateSHA256:        authority.TrustFloorStateSHA256,
		RevocationSequence:           floor.RevocationSequence,
		CurrentRevocationSHA256:      floor.CurrentRevocationSHA256,
		RotationArtifactSHA256:       shaHexV2([]byte(evidence.Envelope)),
		ReceiptArtifactSHA256:        shaHexV2([]byte(evidence.Receipt)),
		ReceiptSelfSHA256:            derived.ReceiptSHA256,
		RotationSequence:             derived.RotationSequence,
		PreviousRotationSHA256:       derived.PreviousRotationSHA256,
		OldRootSHA256:                derived.OldRootSHA256,
		NewRootSHA256:                derived.NewRootSHA256,
		CurrentBundleSHA256:          derived.CurrentBundleSHA256,
		MinimumBundleSequence:        derived.MinimumBundleSequence,
		ProtectedVerifierBuildSHA256: authority.ProtectedVerifierBuildSHA256,
		OldSignerKeyIDsJSON:          oldSignerIDs,
		NewSignerKeyIDsJSON:          newSignerIDs,
		OldRootKeyIDsJSON:            oldRootKeyIDs,
		NewRootKeyIDsJSON:            newRootKeyIDs,
		EffectiveAt:                  derived.EffectiveAt,
		VerifiedAt:                   now.Format(canonicalLayoutV2),
		ValidUntil:                   derived.ExpiresAt,
	}
	seal, ok := trustRotationSealV2(claims)
	if !ok {
		return VerifiedTrustRotationV2{}, failV2(FailureInternalV2)
	}
	return VerifiedTrustRotationV2{claims: claims, seal: seal}, nil
}

func mapTrustRotationFailureV2(err error) error {
	switch finalitytrustrotation.ClassOf(err) {
	case finalitytrustrotation.FailureOldRoot:
		return failV2(FailureTrustV2)
	case finalitytrustrotation.FailureNewRoot, finalitytrustrotation.FailureCanonical:
		return failV2(FailureCanonicalV2)
	case finalitytrustrotation.FailureOldThreshold, finalitytrustrotation.FailureNewThreshold:
		return failV2(FailureSignatureV2)
	case finalitytrustrotation.FailureTime:
		return failV2(FailureTimeV2)
	case finalitytrustrotation.FailureRollback:
		return failV2(FailureRollbackV2)
	case finalitytrustrotation.FailureBinding:
		return failV2(FailureBindingV2)
	default:
		return failV2(FailureInternalV2)
	}
}

func coherentTrustRotationFloorV2(floor finalitytrustfloor.StateV5) bool {
	if !validTrustRotationDigestV2(floor.RootSHA256) ||
		!validTrustRotationDigestV2(floor.EmergencyRootSHA256) ||
		!validTrustRotationDigestV2(floor.CurrentBundleSHA256) {
		return false
	}
	if floor.RotationSequence != 0 && !validTrustRotationDigestV2(floor.CurrentRotationSHA256) {
		return false
	}
	return floor.RevocationSequence == 0 || validTrustRotationDigestV2(floor.CurrentRevocationSHA256)
}

func trustRotationRevokedV2(targets []finalitytrustfloor.RevokedTargetV3, receipt finalitytrustrotation.ReceiptV1, build string, newRoot finalitytrust.RootV1) bool {
	for _, target := range []finalitytrustfloor.RevokedTargetV3{
		{Kind: "ROOT", Value: receipt.OldRootSHA256},
		{Kind: "ROOT", Value: receipt.NewRootSHA256},
		{Kind: "TRUST_BUNDLE", Value: receipt.CurrentBundleSHA256},
		{Kind: "VERIFIER_BUILD", Value: build},
	} {
		if containsTrustRotationRevokedTargetV2(targets, target) {
			return true
		}
	}
	// Frozen V3 policy allows a normal rotation to remove an old key that was
	// revoked but did not authorize this transition. Only actual old signers
	// are dependencies. Every key in the newly activated root must remain
	// unrevoked because all of them become future authorization material.
	for _, keyID := range receipt.OldSignerKeyIDs {
		if containsTrustRotationRevokedTargetV2(targets, finalitytrustfloor.RevokedTargetV3{Kind: "ROOT_KEY", Value: keyID}) {
			return true
		}
	}
	for _, key := range newRoot.Keys {
		if containsTrustRotationRevokedTargetV2(targets, finalitytrustfloor.RevokedTargetV3{Kind: "ROOT_KEY", Value: key.KeyID}) {
			return true
		}
	}
	return false
}

func containsTrustRotationRevokedTargetV2(targets []finalitytrustfloor.RevokedTargetV3, target finalitytrustfloor.RevokedTargetV3) bool {
	wanted := target.Kind + "\x00" + target.Value
	index := sort.Search(len(targets), func(index int) bool {
		return targets[index].Kind+"\x00"+targets[index].Value >= wanted
	})
	return index < len(targets) && targets[index] == target
}

func trustRotationRootKeyIDsJSONV2(root finalitytrust.RootV1) (string, bool) {
	ids := make([]string, 0, len(root.Keys))
	for _, key := range root.Keys {
		ids = append(ids, key.KeyID)
	}
	return canonicalTrustRotationStringsV2(ids)
}

func canonicalTrustRotationStringsV2(values []string) (string, bool) {
	raw, err := json.Marshal(values)
	return string(raw), err == nil
}

func trustRotationSealV2(claims TrustRotationClaimsV2) ([sha256.Size]byte, bool) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(verifiedTrustRotationSealDomainV2))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(payload)
	var seal [sha256.Size]byte
	copy(seal[:], hasher.Sum(nil))
	return seal, true
}

func validTrustRotationDigestV2(value string) bool {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != value {
		return false
	}
	var combined byte
	for _, item := range decoded {
		combined |= item
	}
	return combined != 0
}
