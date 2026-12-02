// Package finalityanchorsignedresultv2 defines an isolated, non-authorizing
// candidate for threshold-signed exact-result receipts.
//
// Verification in this package is consistency evidence only. It performs no
// network, Workflow, Store, database, payment, or authorization action. H1
// remains open until a real Witness implements the atomic result state machine.
package finalityanchorsignedresultv2

import "errors"

const (
	ReceiptSchemaV2 = "w2cpay.finality-anchor-signed-result-receipt.v2"
	ReceiptDomainV2 = "W2CPAY_FINALITY_ANCHOR_SIGNED_RESULT_RECEIPT_V2"

	VerificationPolicyVersionV2 uint64 = 2
	MaximumDocumentV2                  = 256 << 10
)

// SignedResultReceiptV2 is a threshold-signed binding between one exact
// mutation request, one anchor artifact, and one before/after Witness state.
// PrincipalBindingSHA256 is an opaque, high-entropy audience binding and must
// not be derived directly from a certificate SPKI or low-entropy PII.
type SignedResultReceiptV2 struct {
	Schema                           string                           `json:"schema"`
	VerificationPolicyVersion        uint64                           `json:"verification_policy_version"`
	WitnessSetID                     string                           `json:"witness_set_id"`
	AnchorTrustStoreSHA256           string                           `json:"anchor_trust_store_sha256"`
	AnchorTrustSequence              uint64                           `json:"anchor_trust_sequence"`
	StateNamespace                   string                           `json:"state_namespace"`
	PrincipalBindingSHA256           string                           `json:"principal_binding_sha256"`
	AuthorizationGeneration          uint64                           `json:"authorization_generation"`
	RequestID                        string                           `json:"request_id"`
	IdempotencyKey                   string                           `json:"idempotency_key"`
	MutationOperation                string                           `json:"mutation_operation"`
	TransitionOperation              string                           `json:"transition_operation"`
	MutationRequestSHA256            string                           `json:"mutation_request_sha256"`
	RequestEvidenceSchema            string                           `json:"request_evidence_schema"`
	RequestEvidenceSHA256            string                           `json:"request_evidence_sha256"`
	ArtifactType                     string                           `json:"artifact_type"`
	ArtifactSHA256                   string                           `json:"artifact_sha256"`
	BeforeStateSequence              uint64                           `json:"before_state_sequence"`
	AfterStateSequence               uint64                           `json:"after_state_sequence"`
	BeforeCurrentCheckpointSHA256    string                           `json:"before_current_checkpoint_sha256"`
	BeforePendingPrepareSHA256       string                           `json:"before_pending_prepare_sha256"`
	BeforePendingStateSHA256         string                           `json:"before_pending_state_sha256"`
	BeforePendingTransitionOperation string                           `json:"before_pending_transition_operation"`
	AfterCurrentCheckpointSHA256     string                           `json:"after_current_checkpoint_sha256"`
	AfterPendingPrepareSHA256        string                           `json:"after_pending_prepare_sha256"`
	AfterPendingStateSHA256          string                           `json:"after_pending_state_sha256"`
	AfterPendingTransitionOperation  string                           `json:"after_pending_transition_operation"`
	CompletedAt                      string                           `json:"completed_at"`
	Signatures                       []SignedResultReceiptSignatureV2 `json:"signatures"`
}

// SignedResultReceiptSignatureV2 is deliberately independent from the signed
// Prepare/Checkpoint signature domain even though it uses the same TrustV1
// key identifiers and Ed25519 algorithm.
type SignedResultReceiptSignatureV2 struct {
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

// AudienceV2 is protected caller context. Namespace, principal, and every
// before-state member are three-way bound to the canonical RequestV2 and signed
// receipt; Audience is not a bypass around request identity.
// AuthorizationGeneration is the exact original generation expected in the
// signed receipt. MinimumAnchorTrustSequence
// is deliberately coarse fail-closed policy: any protected trust advance makes
// an older receipt ineligible for automatic replay. Replay still requires a
// separate current server-side authorization check.
type AudienceV2 struct {
	StateNamespace                   string
	PrincipalBindingSHA256           string
	AuthorizationGeneration          uint64
	MinimumAnchorTrustSequence       uint64
	BeforeStateSequence              uint64
	BeforeCurrentCheckpointSHA256    string
	BeforePendingPrepareSHA256       string
	BeforePendingStateSHA256         string
	BeforePendingTransitionOperation string
	AfterPendingStateSHA256          string
	AfterPendingTransitionOperation  string
	TransitionOperation              string
}

// ClaimsV2 contains scalar consistency claims. It does not grant mutation or
// Workflow authority, must not authorize across a later policy revision, and
// intentionally contains no mutable byte slices.
type ClaimsV2 struct {
	StateNamespace                   string
	PrincipalBindingSHA256           string
	AuthorizationGeneration          uint64
	RequestID                        string
	IdempotencyKey                   string
	MutationOperation                string
	TransitionOperation              string
	MutationRequestSHA256            string
	MutationResponseSHA256           string
	ArtifactType                     string
	ArtifactSHA256                   string
	SignedReceiptSHA256              string
	AnchorTrustStoreSHA256           string
	AnchorTrustSequence              uint64
	VerifiedMinimumTrustSequence     uint64
	BeforeStateSequence              uint64
	AfterStateSequence               uint64
	BeforeCurrentCheckpointSHA256    string
	BeforePendingPrepareSHA256       string
	BeforePendingStateSHA256         string
	BeforePendingTransitionOperation string
	AfterCurrentCheckpointSHA256     string
	AfterPendingPrepareSHA256        string
	AfterPendingStateSHA256          string
	AfterPendingTransitionOperation  string
	CompletedAt                      string
	// ValidThrough is populated only by Verify*AtAdmissionV2. It is the
	// end-exclusive earliest expiry across the Trust document, every actually
	// selected receipt/Checkpoint/Prepare signing key, and every Checkpoint or
	// Prepare document in the verified chain. Historical verification APIs leave
	// it empty and must not be used as a current-admission grant.
	ValidThrough string
}

type verifiedBindingV2 struct {
	claims      ClaimsV2
	artifactRaw []byte
	receiptRaw  []byte
	requestRaw  []byte
	responseRaw []byte
	seal        string
}

// VerifiedExactResultV2 is sealed against same-process accidental mutation.
// Only the verification functions in this package can construct a valid value.
type VerifiedExactResultV2 struct{ binding *verifiedBindingV2 }

type FailureClass string

const (
	FailureCanonical  FailureClass = "ANCHOR_SIGNED_RESULT_V2_CANONICAL_INVALID"
	FailureTrust      FailureClass = "ANCHOR_SIGNED_RESULT_V2_TRUST_INVALID"
	FailureSignature  FailureClass = "ANCHOR_SIGNED_RESULT_V2_SIGNATURE_INVALID"
	FailureTime       FailureClass = "ANCHOR_SIGNED_RESULT_V2_TIME_INVALID"
	FailureArtifact   FailureClass = "ANCHOR_SIGNED_RESULT_V2_ARTIFACT_INVALID"
	FailureBinding    FailureClass = "ANCHOR_SIGNED_RESULT_V2_BINDING_INVALID"
	FailureTransition FailureClass = "ANCHOR_SIGNED_RESULT_V2_TRANSITION_INVALID"
	FailureInternal   FailureClass = "ANCHOR_SIGNED_RESULT_V2_INTERNAL_UNAVAILABLE"
)

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string {
	return "finality anchor signed result v2 failed: " + string(e.Class)
}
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
		return 188
	case FailureTrust:
		return 189
	case FailureSignature:
		return 190
	case FailureTime:
		return 191
	case FailureArtifact:
		return 192
	case FailureBinding:
		return 193
	case FailureTransition:
		return 194
	default:
		return 195
	}
}
