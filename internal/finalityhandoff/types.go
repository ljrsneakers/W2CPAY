// Package finalityhandoff implements isolated authenticated verifier-to-floor
// operator handoff for the H1 candidate chain.
package finalityhandoff

import "errors"

const (
	PolicyVersionV1     uint64 = 1
	TrustStoreSchemaV1         = "w2cpay.finality-verifier-handoff-trust-store.v1"
	ChallengeSchemaV1          = "w2cpay.finality-verifier-handoff-challenge.v1"
	AttestationSchemaV1        = "w2cpay.finality-verifier-handoff-attestation.v1"
	ReceiptSchemaV1            = "w2cpay.finality-verifier-handoff-receipt.v1"
	AlgorithmV1                = "Ed25519"
	SignatureDomainV1          = "W2CPAY_FINALITY_VERIFIER_HANDOFF_V1"
	ReceiptDomainV1            = "W2CPAY_FINALITY_VERIFIER_HANDOFF_RECEIPT_V1"
)

type FailureClass string

const (
	FailureTrust       FailureClass = "HANDOFF_TRUST_INVALID"
	FailureChallenge   FailureClass = "HANDOFF_CHALLENGE_INVALID"
	FailureAttestation FailureClass = "HANDOFF_ATTESTATION_INVALID"
	FailureSignature   FailureClass = "HANDOFF_SIGNATURE_INVALID"
	FailureTime        FailureClass = "HANDOFF_TIME_INVALID"
	FailureBinding     FailureClass = "HANDOFF_BINDING_INVALID"
	FailureInternal    FailureClass = "HANDOFF_INTERNAL_UNAVAILABLE"
)

func (c FailureClass) ExitCode() int {
	switch c {
	case FailureTrust:
		return 139
	case FailureChallenge:
		return 140
	case FailureAttestation:
		return 141
	case FailureSignature:
		return 142
	case FailureTime:
		return 143
	case FailureBinding:
		return 144
	default:
		return 145
	}
}

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality handoff verification failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureInternal
}

type VerifierKeyV1 struct {
	KeyID              string   `json:"key_id"`
	VerifierID         string   `json:"verifier_id"`
	TrustRootID        string   `json:"trust_root_id"`
	Algorithm          string   `json:"algorithm"`
	PublicKey          string   `json:"public_key"`
	AllowedBuildSHA256 []string `json:"allowed_build_sha256"`
	AllowedOperations  []string `json:"allowed_operations"`
	NotBefore          string   `json:"not_before"`
	ExpiresAt          string   `json:"expires_at"`
	RevocationSequence uint64   `json:"revocation_sequence"`
}
type TrustStoreV1 struct {
	Schema                    string          `json:"schema"`
	VerificationPolicyVersion uint64          `json:"verification_policy_version"`
	Sequence                  uint64          `json:"sequence"`
	IssuedAt                  string          `json:"issued_at"`
	NotBefore                 string          `json:"not_before"`
	ExpiresAt                 string          `json:"expires_at"`
	Keys                      []VerifierKeyV1 `json:"keys"`
}
type ChallengeV1 struct {
	Schema                    string `json:"schema"`
	VerificationPolicyVersion uint64 `json:"verification_policy_version"`
	ChallengeID               string `json:"challenge_id"`
	Nonce                     string `json:"nonce"`
	Operation                 string `json:"operation"`
	ExpectedFloorSHA256       string `json:"expected_floor_sha256"`
	IssuedAt                  string `json:"issued_at"`
	ExpiresAt                 string `json:"expires_at"`
}
type AttestationV1 struct {
	Schema                    string `json:"schema"`
	VerificationPolicyVersion uint64 `json:"verification_policy_version"`
	ChallengeSHA256           string `json:"challenge_sha256"`
	ReceiptFileSHA256         string `json:"receipt_file_sha256"`
	Operation                 string `json:"operation"`
	ExpectedFloorSHA256       string `json:"expected_floor_sha256"`
	VerifierBuildSHA256       string `json:"verifier_build_sha256"`
	VerifierID                string `json:"verifier_id"`
	TrustRootID               string `json:"trust_root_id"`
	KeyID                     string `json:"key_id"`
	Algorithm                 string `json:"algorithm"`
	SignedAt                  string `json:"signed_at"`
	ExpiresAt                 string `json:"expires_at"`
	Signature                 string `json:"signature"`
}
type ReceiptV1 struct {
	Schema                    string `json:"schema"`
	VerificationPolicyVersion uint64 `json:"verification_policy_version"`
	TrustStoreSHA256          string `json:"trust_store_sha256"`
	ChallengeSHA256           string `json:"challenge_sha256"`
	AttestationSHA256         string `json:"attestation_sha256"`
	ReceiptFileSHA256         string `json:"receipt_file_sha256"`
	Operation                 string `json:"operation"`
	ExpectedFloorSHA256       string `json:"expected_floor_sha256"`
	VerifierBuildSHA256       string `json:"verifier_build_sha256"`
	VerifierID                string `json:"verifier_id"`
	TrustRootID               string `json:"trust_root_id"`
	KeyID                     string `json:"key_id"`
	ValidUntil                string `json:"valid_until"`
	ReceiptSHA256             string `json:"receipt_sha256"`
}
