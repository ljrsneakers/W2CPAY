// Package finalitytrust implements the isolated H1 Stage 2d3 signed trust
// distribution candidate. It has no payment, database, network or deployment
// capability.
package finalitytrust

import "errors"

const (
	PolicyVersionV1   uint64 = 1
	RootSchemaV1             = "w2cpay.finality-offline-root.v1"
	BundleSchemaV1           = "w2cpay.finality-trust-bundle.v1"
	ReceiptSchemaV1          = "w2cpay.finality-trust-bundle-receipt.v1"
	AlgorithmV1              = "Ed25519"
	SignatureDomainV1        = "W2CPAY_FINALITY_TRUST_BUNDLE_V1"
	ReceiptDomainV1          = "W2CPAY_FINALITY_TRUST_BUNDLE_RECEIPT_V1"
)

type FailureClass string

const (
	FailureRoot      FailureClass = "TRUST_ROOT_INVALID"
	FailureCanonical FailureClass = "TRUST_BUNDLE_CANONICAL_INVALID"
	FailureSignature FailureClass = "TRUST_BUNDLE_SIGNATURE_INVALID"
	FailureTime      FailureClass = "TRUST_BUNDLE_TIME_INVALID"
	FailureRollback  FailureClass = "TRUST_BUNDLE_ROLLBACK_DETECTED"
	FailureBinding   FailureClass = "TRUST_BUNDLE_BINDING_INVALID"
	FailureInternal  FailureClass = "TRUST_BUNDLE_INTERNAL_UNAVAILABLE"
)

func (c FailureClass) ExitCode() int {
	switch c {
	case FailureRoot:
		return 100
	case FailureCanonical:
		return 101
	case FailureSignature:
		return 102
	case FailureTime:
		return 103
	case FailureRollback:
		return 104
	case FailureBinding:
		return 105
	default:
		return 106
	}
}

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality trust verification failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var e *Failure
	if errors.As(err, &e) && e != nil {
		return e.Class
	}
	return FailureInternal
}

type RootKeyV1 struct {
	KeyID              string `json:"key_id"`
	OperatorID         string `json:"operator_id"`
	TrustRootID        string `json:"trust_root_id"`
	Algorithm          string `json:"algorithm"`
	PublicKey          string `json:"public_key"`
	NotBefore          string `json:"not_before"`
	ExpiresAt          string `json:"expires_at"`
	RevocationSequence uint64 `json:"revocation_sequence"`
}
type RootV1 struct {
	Schema                    string      `json:"schema"`
	VerificationPolicyVersion uint64      `json:"verification_policy_version"`
	RootID                    string      `json:"root_id"`
	Threshold                 uint32      `json:"threshold"`
	Keys                      []RootKeyV1 `json:"keys"`
}
type BundleStatementV1 struct {
	Schema                    string `json:"schema"`
	VerificationPolicyVersion uint64 `json:"verification_policy_version"`
	BundleID                  string `json:"bundle_id"`
	Sequence                  uint64 `json:"sequence"`
	PreviousBundleSHA256      string `json:"previous_bundle_sha256"`
	ObserverManifestSHA256    string `json:"observer_manifest_sha256"`
	VerifierBuildSHA256       string `json:"verifier_build_sha256"`
	IssuedAt                  string `json:"issued_at"`
	NotBefore                 string `json:"not_before"`
	ExpiresAt                 string `json:"expires_at"`
}
type SignatureV1 struct {
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}
type BundleV1 struct {
	Statement  BundleStatementV1 `json:"statement"`
	Signatures []SignatureV1     `json:"signatures"`
}
type FloorV1 struct {
	MinimumSequence     uint64
	CurrentBundleSHA256 string
}
type ReceiptV1 struct {
	Schema                    string   `json:"schema"`
	VerificationPolicyVersion uint64   `json:"verification_policy_version"`
	RootSHA256                string   `json:"root_sha256"`
	BundleSHA256              string   `json:"bundle_sha256"`
	Sequence                  uint64   `json:"sequence"`
	PreviousBundleSHA256      string   `json:"previous_bundle_sha256"`
	ObserverManifestSHA256    string   `json:"observer_manifest_sha256"`
	VerifierBuildSHA256       string   `json:"verifier_build_sha256"`
	SignerKeyIDs              []string `json:"signer_key_ids"`
	ValidUntil                string   `json:"valid_until"`
	ReceiptSHA256             string   `json:"receipt_sha256"`
}
