// Package finalityflooranchor verifies an isolated external non-rollback
// witness protocol for the H1 Floor candidate.
package finalityflooranchor

import "errors"

const (
	PolicyVersionV1    uint64 = 1
	TrustSchemaV1             = "w2cpay.finality-floor-anchor-trust.v1"
	CheckpointSchemaV1        = "w2cpay.finality-floor-anchor-checkpoint.v1"
	PrepareSchemaV1           = "w2cpay.finality-floor-anchor-prepare.v1"
	AlgorithmV1               = "Ed25519"
	CheckpointDomainV1        = "W2CPAY_FINALITY_FLOOR_ANCHOR_CHECKPOINT_V1"
	PrepareDomainV1           = "W2CPAY_FINALITY_FLOOR_ANCHOR_PREPARE_V1"
)

type FailureClass string

const (
	FailureTrust      FailureClass = "FLOOR_ANCHOR_TRUST_INVALID"
	FailureCanonical  FailureClass = "FLOOR_ANCHOR_CANONICAL_INVALID"
	FailureThreshold  FailureClass = "FLOOR_ANCHOR_THRESHOLD_INVALID"
	FailureTime       FailureClass = "FLOOR_ANCHOR_TIME_INVALID"
	FailureRollback   FailureClass = "FLOOR_ANCHOR_ROLLBACK"
	FailureBinding    FailureClass = "FLOOR_ANCHOR_BINDING_INVALID"
	FailureTransition FailureClass = "FLOOR_ANCHOR_TRANSITION_INVALID"
	FailureInternal   FailureClass = "FLOOR_ANCHOR_INTERNAL_UNAVAILABLE"
)

func (c FailureClass) ExitCode() int {
	switch c {
	case FailureTrust:
		return 146
	case FailureCanonical:
		return 147
	case FailureThreshold:
		return 148
	case FailureTime:
		return 149
	case FailureRollback:
		return 150
	case FailureBinding:
		return 151
	case FailureTransition:
		return 152
	default:
		return 153
	}
}

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string { return "finality floor anchor failed: " + string(e.Class) }
func fail(c FailureClass) error  { return &Failure{Class: c} }
func ClassOf(err error) FailureClass {
	var value *Failure
	if errors.As(err, &value) && value != nil {
		return value.Class
	}
	return FailureInternal
}

type WitnessKeyV1 struct {
	KeyID              string `json:"key_id"`
	OperatorID         string `json:"operator_id"`
	TrustRootID        string `json:"trust_root_id"`
	Algorithm          string `json:"algorithm"`
	PublicKey          string `json:"public_key"`
	NotBefore          string `json:"not_before"`
	ExpiresAt          string `json:"expires_at"`
	RevocationSequence uint64 `json:"revocation_sequence"`
}
type TrustV1 struct {
	Schema                    string         `json:"schema"`
	VerificationPolicyVersion uint64         `json:"verification_policy_version"`
	WitnessSetID              string         `json:"witness_set_id"`
	Sequence                  uint64         `json:"sequence"`
	Threshold                 uint32         `json:"threshold"`
	IssuedAt                  string         `json:"issued_at"`
	NotBefore                 string         `json:"not_before"`
	ExpiresAt                 string         `json:"expires_at"`
	Keys                      []WitnessKeyV1 `json:"keys"`
}
type SignatureV1 struct {
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}
type CheckpointV1 struct {
	Schema                    string        `json:"schema"`
	VerificationPolicyVersion uint64        `json:"verification_policy_version"`
	WitnessSetID              string        `json:"witness_set_id"`
	Epoch                     uint64        `json:"epoch"`
	FloorSHA256               string        `json:"floor_sha256"`
	PreviousCheckpointSHA256  string        `json:"previous_checkpoint_sha256"`
	PrepareSHA256             string        `json:"prepare_sha256"`
	IssuedAt                  string        `json:"issued_at"`
	ExpiresAt                 string        `json:"expires_at"`
	Signatures                []SignatureV1 `json:"signatures"`
}
type PrepareV1 struct {
	Schema                    string        `json:"schema"`
	VerificationPolicyVersion uint64        `json:"verification_policy_version"`
	WitnessSetID              string        `json:"witness_set_id"`
	CurrentCheckpointSHA256   string        `json:"current_checkpoint_sha256"`
	CurrentEpoch              uint64        `json:"current_epoch"`
	CurrentFloorSHA256        string        `json:"current_floor_sha256"`
	NextEpoch                 uint64        `json:"next_epoch"`
	NextFloorSHA256           string        `json:"next_floor_sha256"`
	HandoffReceiptSHA256      string        `json:"handoff_receipt_sha256"`
	Operation                 string        `json:"operation"`
	Nonce                     string        `json:"nonce"`
	IssuedAt                  string        `json:"issued_at"`
	ExpiresAt                 string        `json:"expires_at"`
	Signatures                []SignatureV1 `json:"signatures"`
}
