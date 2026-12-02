// Package finalityprotectedimportv2 contains isolated V2 candidate proof
// primitives. It has no database, filesystem, network, payment, or production
// authorization capability.
package finalityprotectedimportv2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
)

const (
	verifiedHandoffSealDomainV2 = "W2CPAY_FINALITY_PROTECTED_IMPORT_VERIFIED_HANDOFF_V2"
	minimumValidityV2           = 30 * time.Second
	canonicalLayoutV2           = "2006-01-02T15:04:05.000000Z"
	maximumEvidenceBytesV2      = 256 << 10
)

type FailureClassV2 string

const (
	FailureInputV2     FailureClassV2 = "IMPORT_V2_INPUT_INVALID"
	FailureCanonicalV2 FailureClassV2 = "IMPORT_V2_CANONICAL_INVALID"
	FailureTrustV2     FailureClassV2 = "IMPORT_V2_TRUST_INVALID"
	FailureSignatureV2 FailureClassV2 = "IMPORT_V2_SIGNATURE_INVALID"
	FailureBindingV2   FailureClassV2 = "IMPORT_V2_BINDING_INVALID"
	FailureRollbackV2  FailureClassV2 = "IMPORT_V2_ROLLBACK_DETECTED"
	FailureTimeV2      FailureClassV2 = "IMPORT_V2_TIME_INVALID"
	FailureInternalV2  FailureClassV2 = "IMPORT_V2_INTERNAL_UNAVAILABLE"
)

type FailureV2 struct{ Class FailureClassV2 }

func (failure *FailureV2) Error() string {
	return "protected import V2 validation failed: " + string(failure.Class)
}

func failV2(class FailureClassV2) error { return &FailureV2{Class: class} }

func ClassOfV2(err error) FailureClassV2 {
	var failure *FailureV2
	if errors.As(err, &failure) && failure != nil {
		return failure.Class
	}
	return FailureInternalV2
}

// HandoffEvidenceV2 is the exact decoded evidence that a future PackageV2
// canonical envelope must carry. Strings make the exact byte sequences
// immutable to safe-Go callers while verification is in progress.
type HandoffEvidenceV2 struct {
	Challenge       string
	Attestation     string
	Receipt         string
	ComposedReceipt string
}

// HandoffAuthorityV2 is supplied by the protected runner. Package bytes may
// bind these values for audit, but may not select them.
type HandoffAuthorityV2 struct {
	TrustStore                  string
	TrustStoreSHA256            string
	ExpectedChallenge           string
	ExpectedOperation           string
	ExpectedVerifierBuildSHA256 string
	ExpectedFloorSHA256         string
}

// HandoffClaimsV2 is a read-only copy of claims derived by real Ed25519
// verification. Constructing this value does not construct authorization.
type HandoffClaimsV2 struct {
	TrustStoreSHA256      string `json:"trust_store_sha256"`
	ChallengeSHA256       string `json:"challenge_sha256"`
	AttestationSHA256     string `json:"attestation_sha256"`
	ComposedReceiptSHA256 string `json:"composed_receipt_sha256"`
	ReceiptArtifactSHA256 string `json:"receipt_artifact_sha256"`
	ReceiptSelfSHA256     string `json:"receipt_self_sha256"`
	Operation             string `json:"operation"`
	ExpectedFloorSHA256   string `json:"expected_floor_sha256"`
	VerifierBuildSHA256   string `json:"verifier_build_sha256"`
	VerifierID            string `json:"verifier_id"`
	TrustRootID           string `json:"trust_root_id"`
	KeyID                 string `json:"key_id"`
	AttestationSignedAt   string `json:"attestation_signed_at"`
	VerifiedAt            string `json:"verified_at"`
	ValidUntil            string `json:"valid_until"`
}

// VerifiedHandoffV2 protects derived claims from mutation. It is not authority:
// a future one-shot verifier must bind its protected authority inputs and this
// proof to the same PackageV2 before any durable or payment effect.
type VerifiedHandoffV2 struct {
	claims HandoffClaimsV2
	seal   [sha256.Size]byte
}

// Claims returns the derived claims only when the private proof seal remains
// valid. The returned struct is a copy and is not itself authorization.
func (verified VerifiedHandoffV2) Claims() (HandoffClaimsV2, bool) {
	expected, ok := handoffSealV2(verified.claims)
	if !ok || subtle.ConstantTimeCompare(expected[:], verified.seal[:]) != 1 {
		return HandoffClaimsV2{}, false
	}
	return verified.claims, true
}

// VerifyHandoffV2 replays the actual finalityhandoff Ed25519 verification and
// requires the derived canonical receipt to equal the carried receipt exactly.
func VerifyHandoffV2(evidence HandoffEvidenceV2, authority HandoffAuthorityV2, now time.Time) (VerifiedHandoffV2, error) {
	if len(evidence.Challenge) == 0 || len(evidence.Challenge) > maximumEvidenceBytesV2 ||
		len(evidence.Attestation) == 0 || len(evidence.Attestation) > maximumEvidenceBytesV2 ||
		len(evidence.Receipt) == 0 || len(evidence.Receipt) > maximumEvidenceBytesV2 ||
		len(evidence.ComposedReceipt) == 0 || len(evidence.ComposedReceipt) > maximumEvidenceBytesV2 ||
		len(authority.TrustStore) == 0 || len(authority.TrustStore) > maximumEvidenceBytesV2 ||
		len(authority.ExpectedChallenge) == 0 || len(authority.ExpectedChallenge) > maximumEvidenceBytesV2 ||
		!validDigestV2(authority.TrustStoreSHA256) || authority.ExpectedOperation == "" ||
		!validDigestV2(authority.ExpectedVerifierBuildSHA256) ||
		!validDigestV2(authority.ExpectedFloorSHA256) || now.IsZero() {
		return VerifiedHandoffV2{}, failV2(FailureInputV2)
	}
	now = now.UTC().Truncate(time.Microsecond)
	if evidence.Challenge != authority.ExpectedChallenge {
		return VerifiedHandoffV2{}, failV2(FailureBindingV2)
	}
	trustRaw := []byte(authority.TrustStore)
	challengeRaw := []byte(evidence.Challenge)
	attestationRaw := []byte(evidence.Attestation)
	composedReceiptRaw := []byte(evidence.ComposedReceipt)
	derived, err := finalityhandoff.Verify(
		trustRaw,
		authority.TrustStoreSHA256,
		challengeRaw,
		attestationRaw,
		composedReceiptRaw,
		authority.ExpectedOperation,
		authority.ExpectedVerifierBuildSHA256,
		now,
	)
	if err != nil {
		switch finalityhandoff.ClassOf(err) {
		case finalityhandoff.FailureTime:
			return VerifiedHandoffV2{}, failV2(FailureTimeV2)
		case finalityhandoff.FailureTrust:
			return VerifiedHandoffV2{}, failV2(FailureTrustV2)
		case finalityhandoff.FailureSignature:
			return VerifiedHandoffV2{}, failV2(FailureSignatureV2)
		case finalityhandoff.FailureChallenge, finalityhandoff.FailureAttestation:
			return VerifiedHandoffV2{}, failV2(FailureCanonicalV2)
		case finalityhandoff.FailureBinding:
			return VerifiedHandoffV2{}, failV2(FailureBindingV2)
		default:
			return VerifiedHandoffV2{}, failV2(FailureInternalV2)
		}
	}
	derivedRaw, err := finalityhandoff.CanonicalReceiptV1(derived)
	if err != nil {
		return VerifiedHandoffV2{}, failV2(FailureInternalV2)
	}
	if string(derivedRaw) != evidence.Receipt || derived.ExpectedFloorSHA256 != authority.ExpectedFloorSHA256 {
		return VerifiedHandoffV2{}, failV2(FailureBindingV2)
	}
	// ReceiptV1 intentionally omits SignedAt. Recover the ledger cutoff only
	// from the exact canonical attestation whose signature was verified above;
	// no caller input may self-report this timestamp.
	attestation, err := finalityhandoff.ParseCanonicalAttestationV1(attestationRaw)
	if err != nil {
		return VerifiedHandoffV2{}, failV2(FailureInternalV2)
	}
	signedAt, signedAtOK := parseTimeV2(attestation.SignedAt)
	if !signedAtOK || signedAt.After(now) {
		return VerifiedHandoffV2{}, failV2(FailureInternalV2)
	}
	validUntil, ok := parseTimeV2(derived.ValidUntil)
	if !ok || !validUntil.After(now.Add(minimumValidityV2)) {
		return VerifiedHandoffV2{}, failV2(FailureTimeV2)
	}
	claims := HandoffClaimsV2{
		TrustStoreSHA256:      derived.TrustStoreSHA256,
		ChallengeSHA256:       derived.ChallengeSHA256,
		AttestationSHA256:     derived.AttestationSHA256,
		ComposedReceiptSHA256: derived.ReceiptFileSHA256,
		ReceiptArtifactSHA256: shaHexV2([]byte(evidence.Receipt)),
		ReceiptSelfSHA256:     derived.ReceiptSHA256,
		Operation:             derived.Operation,
		ExpectedFloorSHA256:   derived.ExpectedFloorSHA256,
		VerifierBuildSHA256:   derived.VerifierBuildSHA256,
		VerifierID:            derived.VerifierID,
		TrustRootID:           derived.TrustRootID,
		KeyID:                 derived.KeyID,
		AttestationSignedAt:   attestation.SignedAt,
		VerifiedAt:            now.Format(canonicalLayoutV2),
		ValidUntil:            derived.ValidUntil,
	}
	seal, ok := handoffSealV2(claims)
	if !ok {
		return VerifiedHandoffV2{}, failV2(FailureInternalV2)
	}
	return VerifiedHandoffV2{claims: claims, seal: seal}, nil
}

func handoffSealV2(claims HandoffClaimsV2) ([sha256.Size]byte, bool) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(verifiedHandoffSealDomainV2))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(payload)
	var seal [sha256.Size]byte
	copy(seal[:], hasher.Sum(nil))
	return seal, true
}

func parseTimeV2(value string) (time.Time, bool) {
	parsed, err := time.Parse(canonicalLayoutV2, value)
	return parsed, err == nil && parsed.Format(canonicalLayoutV2) == value
}

func shaHexV2(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
