// Package finalitytrustrecovery implements isolated Emergency-Root-authorized
// Active Root and Trust Bundle recovery for H1 Stage 2d4.
package finalitytrustrecovery

import "errors"

const (
	PolicyVersionV1   uint64 = 1
	StatementSchemaV1        = "w2cpay.finality-emergency-recovery-statement.v1"
	EnvelopeSchemaV1         = "w2cpay.finality-emergency-recovery-envelope.v1"
	ReceiptSchemaV1          = "w2cpay.finality-emergency-recovery-receipt.v1"
	SignatureDomainV1        = "W2CPAY_FINALITY_EMERGENCY_RECOVERY_V1"
	ReceiptDomainV1          = "W2CPAY_FINALITY_EMERGENCY_RECOVERY_RECEIPT_V1"
)

type FailureClass string

const (
	FailureCompromisedRoot    FailureClass = "RECOVERY_COMPROMISED_ROOT_INVALID"
	FailureEmergencyRoot      FailureClass = "RECOVERY_EMERGENCY_ROOT_INVALID"
	FailureNewRoot            FailureClass = "RECOVERY_NEW_ROOT_INVALID"
	FailureCanonical          FailureClass = "RECOVERY_CANONICAL_INVALID"
	FailureEmergencyThreshold FailureClass = "RECOVERY_EMERGENCY_THRESHOLD_INVALID"
	FailureNewBundle          FailureClass = "RECOVERY_NEW_BUNDLE_INVALID"
	FailureTime               FailureClass = "RECOVERY_TIME_INVALID"
	FailureRollback           FailureClass = "RECOVERY_ROLLBACK"
	FailureBinding            FailureClass = "RECOVERY_BINDING_INVALID"
	FailureInternal           FailureClass = "RECOVERY_INTERNAL_UNAVAILABLE"
)

func (c FailureClass) ExitCode() int {
	switch c {
	case FailureCompromisedRoot:
		return 129
	case FailureEmergencyRoot:
		return 130
	case FailureNewRoot:
		return 131
	case FailureCanonical:
		return 132
	case FailureEmergencyThreshold:
		return 133
	case FailureNewBundle:
		return 134
	case FailureTime:
		return 135
	case FailureRollback:
		return 136
	case FailureBinding:
		return 137
	default:
		return 138
	}
}

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality emergency recovery failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureInternal
}

type TargetV1 struct {
	Kind  string
	Value string
}
type FloorV1 struct {
	CompromisedRootSHA256   string
	EmergencyRootSHA256     string
	MinimumBundleSequence   uint64
	CurrentBundleSHA256     string
	RotationSequence        uint64
	CurrentRotationSHA256   string
	RevocationSequence      uint64
	CurrentRevocationSHA256 string
	RevokedTargets          []TargetV1
}
type StatementV1 struct {
	Schema                    string `json:"schema"`
	VerificationPolicyVersion uint64 `json:"verification_policy_version"`
	RecoveryID                string `json:"recovery_id"`
	RotationSequence          uint64 `json:"rotation_sequence"`
	PreviousRotationSHA256    string `json:"previous_rotation_sha256"`
	RevocationSequence        uint64 `json:"revocation_sequence"`
	CurrentRevocationSHA256   string `json:"current_revocation_sha256"`
	CompromisedRootSHA256     string `json:"compromised_root_sha256"`
	EmergencyRootSHA256       string `json:"emergency_root_sha256"`
	NewRootSHA256             string `json:"new_root_sha256"`
	PreviousBundleSHA256      string `json:"previous_bundle_sha256"`
	PreviousBundleSequence    uint64 `json:"previous_bundle_sequence"`
	NewBundleSHA256           string `json:"new_bundle_sha256"`
	NewBundleSequence         uint64 `json:"new_bundle_sequence"`
	IssuedAt                  string `json:"issued_at"`
	EffectiveAt               string `json:"effective_at"`
	ExpiresAt                 string `json:"expires_at"`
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
type ReceiptV1 struct {
	Schema                    string   `json:"schema"`
	VerificationPolicyVersion uint64   `json:"verification_policy_version"`
	RecoverySHA256            string   `json:"recovery_sha256"`
	RotationSequence          uint64   `json:"rotation_sequence"`
	PreviousRotationSHA256    string   `json:"previous_rotation_sha256"`
	RevocationSequence        uint64   `json:"revocation_sequence"`
	CurrentRevocationSHA256   string   `json:"current_revocation_sha256"`
	CompromisedRootSHA256     string   `json:"compromised_root_sha256"`
	EmergencyRootSHA256       string   `json:"emergency_root_sha256"`
	NewRootSHA256             string   `json:"new_root_sha256"`
	PreviousBundleSHA256      string   `json:"previous_bundle_sha256"`
	PreviousBundleSequence    uint64   `json:"previous_bundle_sequence"`
	NewBundleSHA256           string   `json:"new_bundle_sha256"`
	NewBundleSequence         uint64   `json:"new_bundle_sequence"`
	NewBundleReceiptSHA256    string   `json:"new_bundle_receipt_sha256"`
	ObserverManifestSHA256    string   `json:"observer_manifest_sha256"`
	VerifierBuildSHA256       string   `json:"verifier_build_sha256"`
	EmergencySignerKeyIDs     []string `json:"emergency_signer_key_ids"`
	NewRootSignerKeyIDs       []string `json:"new_root_signer_key_ids"`
	EffectiveAt               string   `json:"effective_at"`
	ExpiresAt                 string   `json:"expires_at"`
	ReceiptSHA256             string   `json:"receipt_sha256"`
}
