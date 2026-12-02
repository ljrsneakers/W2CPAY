// Package finalitytrustrotation implements isolated dual-threshold offline
// root rotation for the H1 Stage 2d4 candidate.
package finalitytrustrotation

import "errors"

const (
	PolicyVersionV1   uint64 = 1
	StatementSchemaV1        = "w2cpay.finality-root-rotation-statement.v1"
	EnvelopeSchemaV1         = "w2cpay.finality-root-rotation-envelope.v1"
	ReceiptSchemaV1          = "w2cpay.finality-root-rotation-receipt.v1"
	SignatureDomainV1        = "W2CPAY_FINALITY_ROOT_ROTATION_V1"
	ReceiptDomainV1          = "W2CPAY_FINALITY_ROOT_ROTATION_RECEIPT_V1"
)

type FailureClass string

const (
	FailureOldRoot      FailureClass = "ROOT_ROTATION_OLD_ROOT_INVALID"
	FailureNewRoot      FailureClass = "ROOT_ROTATION_NEW_ROOT_INVALID"
	FailureCanonical    FailureClass = "ROOT_ROTATION_CANONICAL_INVALID"
	FailureOldThreshold FailureClass = "ROOT_ROTATION_OLD_THRESHOLD_INVALID"
	FailureNewThreshold FailureClass = "ROOT_ROTATION_NEW_THRESHOLD_INVALID"
	FailureTime         FailureClass = "ROOT_ROTATION_TIME_INVALID"
	FailureRollback     FailureClass = "ROOT_ROTATION_ROLLBACK"
	FailureBinding      FailureClass = "ROOT_ROTATION_BINDING_INVALID"
	FailureInternal     FailureClass = "ROOT_ROTATION_INTERNAL_UNAVAILABLE"
)

func (c FailureClass) ExitCode() int {
	switch c {
	case FailureOldRoot:
		return 112
	case FailureNewRoot:
		return 113
	case FailureCanonical:
		return 114
	case FailureOldThreshold:
		return 115
	case FailureNewThreshold:
		return 116
	case FailureTime:
		return 117
	case FailureRollback:
		return 118
	case FailureBinding:
		return 119
	default:
		return 120
	}
}

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality root rotation failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureInternal
}

type StatementV1 struct {
	Schema                    string `json:"schema"`
	VerificationPolicyVersion uint64 `json:"verification_policy_version"`
	RotationID                string `json:"rotation_id"`
	RotationSequence          uint64 `json:"rotation_sequence"`
	PreviousRotationSHA256    string `json:"previous_rotation_sha256"`
	OldRootSHA256             string `json:"old_root_sha256"`
	NewRootSHA256             string `json:"new_root_sha256"`
	CurrentBundleSHA256       string `json:"current_bundle_sha256"`
	MinimumBundleSequence     uint64 `json:"minimum_bundle_sequence"`
	IssuedAt                  string `json:"issued_at"`
	EffectiveAt               string `json:"effective_at"`
	ExpiresAt                 string `json:"expires_at"`
}
type EnvelopeV1 struct {
	Schema            string        `json:"schema"`
	Statement         StatementV1   `json:"statement"`
	OldRootSignatures []SignatureV1 `json:"old_root_signatures"`
	NewRootSignatures []SignatureV1 `json:"new_root_signatures"`
}
type SignatureV1 struct {
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}
type FloorV1 struct {
	RootSHA256            string
	MinimumBundleSequence uint64
	CurrentBundleSHA256   string
	RotationSequence      uint64
	CurrentRotationSHA256 string
}
type ReceiptV1 struct {
	Schema                    string   `json:"schema"`
	VerificationPolicyVersion uint64   `json:"verification_policy_version"`
	RotationSHA256            string   `json:"rotation_sha256"`
	RotationSequence          uint64   `json:"rotation_sequence"`
	PreviousRotationSHA256    string   `json:"previous_rotation_sha256"`
	OldRootSHA256             string   `json:"old_root_sha256"`
	NewRootSHA256             string   `json:"new_root_sha256"`
	CurrentBundleSHA256       string   `json:"current_bundle_sha256"`
	MinimumBundleSequence     uint64   `json:"minimum_bundle_sequence"`
	OldSignerKeyIDs           []string `json:"old_signer_key_ids"`
	NewSignerKeyIDs           []string `json:"new_signer_key_ids"`
	EffectiveAt               string   `json:"effective_at"`
	ExpiresAt                 string   `json:"expires_at"`
	ReceiptSHA256             string   `json:"receipt_sha256"`
}
