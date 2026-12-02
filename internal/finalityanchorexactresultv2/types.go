// Package finalityanchorexactresultv2 defines an isolated, non-authorizing
// candidate ABI for exact replay of remote Floor-anchor mutation results.
//
// It performs no network, Store, database, workflow, or authorization action.
// Successful parsing or binding is consistency evidence only; H1 remains open.
package finalityanchorexactresultv2

import (
	"encoding/json"
	"errors"
)

const (
	RequestSchemaV2          = "w2cpay.finality-anchor-mutation-request.v2"
	ResponseSchemaV2         = "w2cpay.finality-anchor-mutation-response.v2"
	ResultQuerySchemaV1      = "w2cpay.finality-anchor-result-query.v1"
	PrepareEvidenceSchemaV2  = "w2cpay.finality-anchor-prepare-evidence.v2"
	FinalizeEvidenceSchemaV2 = "w2cpay.finality-anchor-finalize-evidence.v2"

	OperationPrepare  = "prepare"
	OperationFinalize = "finalize"
	StatusOK          = "OK"

	RequestDigestDomainV2 = "W2CPAY_FINALITY_ANCHOR_MUTATION_REQUEST_V2"
	MaximumDocumentV2     = 256 << 10
)

type RequestV2 struct {
	Schema                       string          `json:"schema"`
	RequestID                    string          `json:"request_id"`
	IdempotencyKey               string          `json:"idempotency_key"`
	Operation                    string          `json:"operation"`
	StateNamespace               string          `json:"state_namespace"`
	PrincipalBindingSHA256       string          `json:"principal_binding_sha256"`
	ExpectedStateSequence        uint64          `json:"expected_state_sequence"`
	ExpectedCheckpointSHA256     string          `json:"expected_checkpoint_sha256"`
	ExpectedPendingPrepareSHA256 string          `json:"expected_pending_prepare_sha256"`
	EvidenceSchema               string          `json:"evidence_schema"`
	EvidenceSHA256               string          `json:"evidence_sha256"`
	Evidence                     json.RawMessage `json:"evidence"`
}

// PrepareEvidenceV2 binds the mutation request to every unsigned transition
// field that must be reproduced by the canonical signed Prepare artifact.
type PrepareEvidenceV2 struct {
	Schema               string `json:"schema"`
	CurrentEpoch         uint64 `json:"current_epoch"`
	CurrentFloorSHA256   string `json:"current_floor_sha256"`
	NextEpoch            uint64 `json:"next_epoch"`
	NextFloorSHA256      string `json:"next_floor_sha256"`
	HandoffReceiptSHA256 string `json:"handoff_receipt_sha256"`
	PendingStateSHA256   string `json:"pending_state_sha256"`
	TransitionOperation  string `json:"transition_operation"`
}

// FinalizeEvidenceV2 binds the exact pending-state identity and the Prepare,
// epoch, and Floor values that the resulting Checkpoint must reproduce.
type FinalizeEvidenceV2 struct {
	Schema                string `json:"schema"`
	ExpectedPrepareSHA256 string `json:"expected_prepare_sha256"`
	PendingStateSHA256    string `json:"pending_state_sha256"`
	NextEpoch             uint64 `json:"next_epoch"`
	NextFloorSHA256       string `json:"next_floor_sha256"`
}

type ResponseV2 struct {
	Schema                  string `json:"schema"`
	RequestID               string `json:"request_id"`
	IdempotencyKey          string `json:"idempotency_key"`
	Operation               string `json:"operation"`
	MutationRequestSHA256   string `json:"mutation_request_sha256"`
	Status                  string `json:"status"`
	ArtifactType            string `json:"artifact_type"`
	ArtifactSHA256          string `json:"artifact_sha256"`
	ArtifactBase64          string `json:"artifact_base64"`
	WitnessStateSequence    uint64 `json:"witness_state_sequence"`
	CurrentCheckpointSHA256 string `json:"current_checkpoint_sha256"`
	PendingPrepareSHA256    string `json:"pending_prepare_sha256"`
}

type ResultQueryV1 struct {
	Schema                 string `json:"schema"`
	StateNamespace         string `json:"state_namespace"`
	PrincipalBindingSHA256 string `json:"principal_binding_sha256"`
	Operation              string `json:"operation"`
	IdempotencyKey         string `json:"idempotency_key"`
	MutationRequestSHA256  string `json:"mutation_request_sha256"`
}

type FailureClass string

const (
	FailureCanonical FailureClass = "ANCHOR_EXACT_RESULT_V2_CANONICAL_INVALID"
	FailureDigest    FailureClass = "ANCHOR_EXACT_RESULT_V2_DIGEST_INVALID"
	FailureArtifact  FailureClass = "ANCHOR_EXACT_RESULT_V2_ARTIFACT_INVALID"
	FailureBinding   FailureClass = "ANCHOR_EXACT_RESULT_V2_BINDING_INVALID"
	FailureInternal  FailureClass = "ANCHOR_EXACT_RESULT_V2_INTERNAL_UNAVAILABLE"
)

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string    { return "finality anchor exact result v2 failed: " + string(e.Class) }
func fail(class FailureClass) error { return &Failure{Class: class} }

func ClassOf(err error) FailureClass {
	var failure *Failure
	if errors.As(err, &failure) && failure != nil {
		return failure.Class
	}
	return FailureInternal
}

func (class FailureClass) ExitCode() int {
	switch class {
	case FailureCanonical:
		return 183
	case FailureDigest:
		return 184
	case FailureArtifact:
		return 185
	case FailureBinding:
		return 186
	default:
		return 187
	}
}
