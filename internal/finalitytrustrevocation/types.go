// Package finalitytrustrevocation implements isolated emergency revocation
// verification for the H1 Stage 2d4 candidate.
package finalitytrustrevocation

import "errors"

const (
	PolicyVersionV1   uint64 = 1
	StatementSchemaV1        = "w2cpay.finality-emergency-revocation-statement.v1"
	EnvelopeSchemaV1         = "w2cpay.finality-emergency-revocation-envelope.v1"
	ReceiptSchemaV1          = "w2cpay.finality-emergency-revocation-receipt.v1"
	SignatureDomainV1        = "W2CPAY_FINALITY_EMERGENCY_REVOCATION_V1"
	ReceiptDomainV1          = "W2CPAY_FINALITY_EMERGENCY_REVOCATION_RECEIPT_V1"
)

type FailureClass string

const (
	FailureActiveRoot    FailureClass = "REVOCATION_ACTIVE_ROOT_INVALID"
	FailureEmergencyRoot FailureClass = "REVOCATION_EMERGENCY_ROOT_INVALID"
	FailureCanonical     FailureClass = "REVOCATION_CANONICAL_INVALID"
	FailureThreshold     FailureClass = "REVOCATION_THRESHOLD_INVALID"
	FailureTime          FailureClass = "REVOCATION_TIME_INVALID"
	FailureRollback      FailureClass = "REVOCATION_ROLLBACK"
	FailureBinding       FailureClass = "REVOCATION_BINDING_INVALID"
	FailureInternal      FailureClass = "REVOCATION_INTERNAL_UNAVAILABLE"
)

func (c FailureClass) ExitCode() int {
	switch c {
	case FailureActiveRoot:
		return 121
	case FailureEmergencyRoot:
		return 122
	case FailureCanonical:
		return 123
	case FailureThreshold:
		return 124
	case FailureTime:
		return 125
	case FailureRollback:
		return 126
	case FailureBinding:
		return 127
	default:
		return 128
	}
}

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality emergency revocation failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureInternal
}

type TargetV1 struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}
type StatementV1 struct {
	Schema                    string     `json:"schema"`
	VerificationPolicyVersion uint64     `json:"verification_policy_version"`
	RevocationID              string     `json:"revocation_id"`
	RevocationSequence        uint64     `json:"revocation_sequence"`
	PreviousRevocationSHA256  string     `json:"previous_revocation_sha256"`
	ActiveRootSHA256          string     `json:"active_root_sha256"`
	CurrentBundleSHA256       string     `json:"current_bundle_sha256"`
	MinimumBundleSequence     uint64     `json:"minimum_bundle_sequence"`
	Targets                   []TargetV1 `json:"targets"`
	IssuedAt                  string     `json:"issued_at"`
	EffectiveAt               string     `json:"effective_at"`
	ExpiresAt                 string     `json:"expires_at"`
}
type SignatureV1 struct {
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}
type EnvelopeV1 struct {
	Schema              string        `json:"schema"`
	Statement           StatementV1   `json:"statement"`
	EmergencySignatures []SignatureV1 `json:"emergency_signatures"`
}
type FloorV1 struct {
	ActiveRootSHA256        string
	MinimumBundleSequence   uint64
	CurrentBundleSHA256     string
	RevocationSequence      uint64
	CurrentRevocationSHA256 string
}
type ReceiptV1 struct {
	Schema                    string     `json:"schema"`
	VerificationPolicyVersion uint64     `json:"verification_policy_version"`
	RevocationSHA256          string     `json:"revocation_sha256"`
	RevocationSequence        uint64     `json:"revocation_sequence"`
	PreviousRevocationSHA256  string     `json:"previous_revocation_sha256"`
	ActiveRootSHA256          string     `json:"active_root_sha256"`
	EmergencyRootSHA256       string     `json:"emergency_root_sha256"`
	CurrentBundleSHA256       string     `json:"current_bundle_sha256"`
	MinimumBundleSequence     uint64     `json:"minimum_bundle_sequence"`
	Targets                   []TargetV1 `json:"targets"`
	SignerKeyIDs              []string   `json:"signer_key_ids"`
	EffectiveAt               string     `json:"effective_at"`
	ExpiresAt                 string     `json:"expires_at"`
	ReceiptSHA256             string     `json:"receipt_sha256"`
}
