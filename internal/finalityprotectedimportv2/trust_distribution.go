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
)

const verifiedTrustDistributionSealDomainV2 = "W2CPAY_FINALITY_PROTECTED_IMPORT_VERIFIED_TRUST_DISTRIBUTION_V2"

// TrustDistributionEvidenceV2 is the exact signed bundle and carried derived
// receipt that a future PackageV2 canonical envelope must contain.
type TrustDistributionEvidenceV2 struct {
	Bundle  string
	Receipt string
}

// TrustDistributionAuthorityV2 comes exclusively from the protected trust
// floor and importer policy, never from package-selected authority.
type TrustDistributionAuthorityV2 struct {
	RootRaw                        string
	TrustFloorState                string
	TrustFloorStateSHA256          string
	ExpectedObserverManifestSHA256 string
	ExpectedVerifierBuildSHA256    string
}

type TrustDistributionClaimsV2 struct {
	TrustFloorStateSHA256    string `json:"trust_floor_state_sha256"`
	AuthorityMinimumSequence uint64 `json:"authority_minimum_sequence"`
	RevocationSequence       uint64 `json:"revocation_sequence"`
	CurrentRevocationSHA256  string `json:"current_revocation_sha256"`
	RootSHA256               string `json:"root_sha256"`
	BundleSHA256             string `json:"bundle_sha256"`
	ReceiptArtifactSHA256    string `json:"receipt_artifact_sha256"`
	ReceiptSelfSHA256        string `json:"receipt_self_sha256"`
	Sequence                 uint64 `json:"sequence"`
	PreviousBundleSHA256     string `json:"previous_bundle_sha256"`
	ObserverManifestSHA256   string `json:"observer_manifest_sha256"`
	VerifierBuildSHA256      string `json:"verifier_build_sha256"`
	SignerKeyIDsJSON         string `json:"signer_key_ids_json"`
	VerifiedAt               string `json:"verified_at"`
	ValidUntil               string `json:"valid_until"`
}

// VerifiedTrustDistributionV2 detects mutation of claims derived relative to a
// caller-supplied authority snapshot. It is audit evidence, not a secret MAC,
// capability, durable-import token, or payment authorization.
type VerifiedTrustDistributionV2 struct {
	claims TrustDistributionClaimsV2
	seal   [sha256.Size]byte
}

func (verified VerifiedTrustDistributionV2) Claims() (TrustDistributionClaimsV2, bool) {
	expected, ok := trustDistributionSealV2(verified.claims)
	if !ok || subtle.ConstantTimeCompare(expected[:], verified.seal[:]) != 1 {
		return TrustDistributionClaimsV2{}, false
	}
	return verified.claims, true
}

// VerifyTrustDistributionV2 replays the offline-root threshold signatures,
// binds them to an exact protected floor state, checks cumulative revocations,
// and requires exact equality with the carried canonical receipt. The result is
// a mutation-resistant proof, not standalone import or payment authority.
func VerifyTrustDistributionV2(evidence TrustDistributionEvidenceV2, authority TrustDistributionAuthorityV2, now time.Time) (VerifiedTrustDistributionV2, error) {
	if len(evidence.Bundle) == 0 || len(evidence.Bundle) > maximumEvidenceBytesV2 ||
		len(evidence.Receipt) == 0 || len(evidence.Receipt) > maximumEvidenceBytesV2 ||
		len(authority.RootRaw) == 0 || len(authority.RootRaw) > maximumEvidenceBytesV2 ||
		len(authority.TrustFloorState) == 0 || len(authority.TrustFloorState) > maximumEvidenceBytesV2 || now.IsZero() ||
		!validDigestV2(authority.TrustFloorStateSHA256) ||
		!validDigestV2(authority.ExpectedObserverManifestSHA256) || !validDigestV2(authority.ExpectedVerifierBuildSHA256) {
		return VerifiedTrustDistributionV2{}, failV2(FailureInputV2)
	}
	now = now.UTC().Truncate(time.Microsecond)
	rootRaw := []byte(authority.RootRaw)
	floorRaw := []byte(authority.TrustFloorState)
	bundleRaw := []byte(evidence.Bundle)
	if subtle.ConstantTimeCompare([]byte(shaHexV2(floorRaw)), []byte(authority.TrustFloorStateSHA256)) != 1 {
		return VerifiedTrustDistributionV2{}, failV2(FailureTrustV2)
	}
	floor, err := finalitytrustfloor.ParseCanonicalStateV5(floorRaw)
	if err != nil {
		return VerifiedTrustDistributionV2{}, failV2(FailureTrustV2)
	}
	if !coherentTrustFloorV2(floor) {
		return VerifiedTrustDistributionV2{}, failV2(FailureTrustV2)
	}
	derived, err := finalitytrust.Verify(
		rootRaw,
		floor.RootSHA256,
		bundleRaw,
		finalitytrust.FloorV1{
			MinimumSequence:     floor.MinimumBundleSequence,
			CurrentBundleSHA256: floor.CurrentBundleSHA256,
		},
		now,
	)
	if err != nil {
		switch finalitytrust.ClassOf(err) {
		case finalitytrust.FailureTime:
			return VerifiedTrustDistributionV2{}, failV2(FailureTimeV2)
		case finalitytrust.FailureRoot:
			return VerifiedTrustDistributionV2{}, failV2(FailureTrustV2)
		case finalitytrust.FailureSignature:
			return VerifiedTrustDistributionV2{}, failV2(FailureSignatureV2)
		case finalitytrust.FailureCanonical:
			return VerifiedTrustDistributionV2{}, failV2(FailureCanonicalV2)
		case finalitytrust.FailureRollback:
			return VerifiedTrustDistributionV2{}, failV2(FailureRollbackV2)
		case finalitytrust.FailureBinding:
			return VerifiedTrustDistributionV2{}, failV2(FailureBindingV2)
		default:
			return VerifiedTrustDistributionV2{}, failV2(FailureInternalV2)
		}
	}
	if derived.Sequence <= floor.MinimumBundleSequence {
		return VerifiedTrustDistributionV2{}, failV2(FailureRollbackV2)
	}
	if derived.PreviousBundleSHA256 != floor.CurrentBundleSHA256 {
		return VerifiedTrustDistributionV2{}, failV2(FailureBindingV2)
	}
	derivedRaw, err := finalitytrust.CanonicalReceiptV1(derived)
	if err != nil {
		return VerifiedTrustDistributionV2{}, failV2(FailureInternalV2)
	}
	if string(derivedRaw) != evidence.Receipt || derived.ObserverManifestSHA256 != authority.ExpectedObserverManifestSHA256 ||
		derived.VerifierBuildSHA256 != authority.ExpectedVerifierBuildSHA256 {
		return VerifiedTrustDistributionV2{}, failV2(FailureBindingV2)
	}
	if trustDistributionRevokedV2(floor.RevokedTargets, derived) {
		return VerifiedTrustDistributionV2{}, failV2(FailureTrustV2)
	}
	validUntil, ok := parseTimeV2(derived.ValidUntil)
	if !ok {
		return VerifiedTrustDistributionV2{}, failV2(FailureInternalV2)
	}
	if !validUntil.After(now.Add(minimumValidityV2)) {
		return VerifiedTrustDistributionV2{}, failV2(FailureTimeV2)
	}
	signerKeyIDs, err := json.Marshal(derived.SignerKeyIDs)
	if err != nil {
		return VerifiedTrustDistributionV2{}, failV2(FailureInternalV2)
	}
	claims := TrustDistributionClaimsV2{
		TrustFloorStateSHA256:    authority.TrustFloorStateSHA256,
		AuthorityMinimumSequence: floor.MinimumBundleSequence,
		RevocationSequence:       floor.RevocationSequence,
		CurrentRevocationSHA256:  floor.CurrentRevocationSHA256,
		RootSHA256:               derived.RootSHA256,
		BundleSHA256:             derived.BundleSHA256,
		ReceiptArtifactSHA256:    shaHexV2([]byte(evidence.Receipt)),
		ReceiptSelfSHA256:        derived.ReceiptSHA256,
		Sequence:                 derived.Sequence,
		PreviousBundleSHA256:     derived.PreviousBundleSHA256,
		ObserverManifestSHA256:   derived.ObserverManifestSHA256,
		VerifierBuildSHA256:      derived.VerifierBuildSHA256,
		SignerKeyIDsJSON:         string(signerKeyIDs),
		VerifiedAt:               now.Format(canonicalLayoutV2),
		ValidUntil:               derived.ValidUntil,
	}
	seal, ok := trustDistributionSealV2(claims)
	if !ok {
		return VerifiedTrustDistributionV2{}, failV2(FailureInternalV2)
	}
	return VerifiedTrustDistributionV2{claims: claims, seal: seal}, nil
}

func coherentTrustFloorV2(floor finalitytrustfloor.StateV5) bool {
	if !validDigestV2(floor.RootSHA256) || !validDigestV2(floor.EmergencyRootSHA256) ||
		!validDigestV2(floor.CurrentBundleSHA256) {
		return false
	}
	if floor.RotationSequence != 0 && !validDigestV2(floor.CurrentRotationSHA256) {
		return false
	}
	return floor.RevocationSequence == 0 || validDigestV2(floor.CurrentRevocationSHA256)
}

func trustDistributionRevokedV2(targets []finalitytrustfloor.RevokedTargetV3, receipt finalitytrust.ReceiptV1) bool {
	for _, target := range []finalitytrustfloor.RevokedTargetV3{
		{Kind: "ROOT", Value: receipt.RootSHA256},
		{Kind: "TRUST_BUNDLE", Value: receipt.BundleSHA256},
		{Kind: "VERIFIER_BUILD", Value: receipt.VerifierBuildSHA256},
		{Kind: "OBSERVER_MANIFEST", Value: receipt.ObserverManifestSHA256},
	} {
		if containsRevokedTargetV2(targets, target) {
			return true
		}
	}
	for _, keyID := range receipt.SignerKeyIDs {
		if containsRevokedTargetV2(targets, finalitytrustfloor.RevokedTargetV3{Kind: "ROOT_KEY", Value: keyID}) {
			return true
		}
	}
	return false
}

func containsRevokedTargetV2(targets []finalitytrustfloor.RevokedTargetV3, target finalitytrustfloor.RevokedTargetV3) bool {
	wanted := target.Kind + "\x00" + target.Value
	index := sort.Search(len(targets), func(index int) bool {
		return targets[index].Kind+"\x00"+targets[index].Value >= wanted
	})
	return index < len(targets) && targets[index] == target
}

func trustDistributionSealV2(claims TrustDistributionClaimsV2) ([sha256.Size]byte, bool) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(verifiedTrustDistributionSealDomainV2))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(payload)
	var seal [sha256.Size]byte
	copy(seal[:], hasher.Sum(nil))
	return seal, true
}

func validDigestV2(value string) bool {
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
