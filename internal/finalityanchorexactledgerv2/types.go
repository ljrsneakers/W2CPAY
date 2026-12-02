// Package finalityanchorexactledgerv2 defines an isolated, non-authorizing
// candidate state machine for a Witness exact-result ledger.
//
// It has no network, Workflow, production Store, database, signing-key, or
// payment consumer. In particular, an Engine success is consistency evidence
// only and does not grant endpoint authorization or production import
// authority. H1 remains open until a real Witness implements and proves the
// TransactionalStore contract under crash, replication, and failover.
package finalityanchorexactledgerv2

import (
	"context"
	"errors"
	"time"
)

const (
	StateSchemaV2      = "w2cpay.finality-anchor-exact-ledger-state.v2"
	TransitionSchemaV2 = "w2cpay.finality-anchor-exact-ledger-transition.v2"
	RecordSchemaV2     = "w2cpay.finality-anchor-exact-ledger-record.v2"
	TombstoneSchemaV2  = "w2cpay.finality-anchor-exact-ledger-tombstone.v2"

	MaximumDocumentV2 = 256 << 10
	// MaximumFactoryDurationV2 bounds the period during which external signing
	// can outlive the protected authorization/Trust/state transaction. A
	// production caller should normally impose an even shorter context timeout.
	MaximumFactoryDurationV2 = 30 * time.Second
)

// KeyFieldsV2 is copied and validated by NewKeyV2. PrincipalID is the stable
// server-side authorization principal, not the public principal-binding hash.
type KeyFieldsV2 struct {
	PrincipalID    string
	IdempotencyKey string
}

type keyBindingV2 struct {
	principalID    string
	idempotencyKey string
	seal           string
}

// KeyV2 is the sole ledger identity. Operation is deliberately excluded so a
// key cannot be reused across Prepare and Finalize.
type KeyV2 struct{ binding *keyBindingV2 }

// StateFieldsV2 is copied and canonicalized by NewStateV2.
type StateFieldsV2 struct {
	StateNamespace             string
	Sequence                   uint64
	CurrentCheckpointSHA256    string
	PendingPrepareSHA256       string
	PendingStateSHA256         string
	PendingTransitionOperation string
}

type stateDocumentV2 struct {
	Schema                     string `json:"schema"`
	StateNamespace             string `json:"state_namespace"`
	Sequence                   uint64 `json:"sequence"`
	CurrentCheckpointSHA256    string `json:"current_checkpoint_sha256"`
	PendingPrepareSHA256       string `json:"pending_prepare_sha256"`
	PendingStateSHA256         string `json:"pending_state_sha256"`
	PendingTransitionOperation string `json:"pending_transition_operation"`
}

// StateV2 is an immutable canonical snapshot. Its byte accessors always copy.
type StateV2 struct {
	document stateDocumentV2
	raw      []byte
	digest   string
	seal     string
}

type transitionDocumentV2 struct {
	Schema                           string `json:"schema"`
	PrincipalID                      string `json:"principal_id"`
	IdempotencyKey                   string `json:"idempotency_key"`
	StateNamespace                   string `json:"state_namespace"`
	Operation                        string `json:"operation"`
	TransitionOperation              string `json:"transition_operation"`
	MutationRequestSHA256            string `json:"mutation_request_sha256"`
	MutationResponseSHA256           string `json:"mutation_response_sha256"`
	SignedReceiptSHA256              string `json:"signed_receipt_sha256"`
	ArtifactType                     string `json:"artifact_type"`
	ArtifactSHA256                   string `json:"artifact_sha256"`
	BeforeStateSequence              uint64 `json:"before_state_sequence"`
	BeforeCurrentCheckpointSHA256    string `json:"before_current_checkpoint_sha256"`
	BeforePendingPrepareSHA256       string `json:"before_pending_prepare_sha256"`
	BeforePendingStateSHA256         string `json:"before_pending_state_sha256"`
	BeforePendingTransitionOperation string `json:"before_pending_transition_operation"`
	AfterStateSequence               uint64 `json:"after_state_sequence"`
	AfterCurrentCheckpointSHA256     string `json:"after_current_checkpoint_sha256"`
	AfterPendingPrepareSHA256        string `json:"after_pending_prepare_sha256"`
	AfterPendingStateSHA256          string `json:"after_pending_state_sha256"`
	AfterPendingTransitionOperation  string `json:"after_pending_transition_operation"`
	BeforeStateSHA256                string `json:"before_state_sha256"`
	AfterStateSHA256                 string `json:"after_state_sha256"`
	AuthorizationGeneration          uint64 `json:"authorization_generation"`
	CompletedAt                      string `json:"completed_at"`
}

// TransitionV2 is the immutable transition-log value atomically published
// with StateV2 and RecordV2.
type TransitionV2 struct {
	document transitionDocumentV2
	raw      []byte
	digest   string
	seal     string
}

type recordDocumentV2 struct {
	Schema                  string `json:"schema"`
	PrincipalID             string `json:"principal_id"`
	IdempotencyKey          string `json:"idempotency_key"`
	StateNamespace          string `json:"state_namespace"`
	Operation               string `json:"operation"`
	TransitionOperation     string `json:"transition_operation"`
	MutationRequestSHA256   string `json:"mutation_request_sha256"`
	MutationRequestBase64   string `json:"mutation_request_base64"`
	MutationResponseSHA256  string `json:"mutation_response_sha256"`
	MutationResponseBase64  string `json:"mutation_response_base64"`
	SignedReceiptSHA256     string `json:"signed_receipt_sha256"`
	SignedReceiptBase64     string `json:"signed_receipt_base64"`
	ArtifactType            string `json:"artifact_type"`
	ArtifactSHA256          string `json:"artifact_sha256"`
	ArtifactBase64          string `json:"artifact_base64"`
	BeforeCheckpointSHA256  string `json:"before_checkpoint_sha256"`
	BeforeCheckpointBase64  string `json:"before_checkpoint_base64"`
	BeforePrepareSHA256     string `json:"before_prepare_sha256"`
	BeforePrepareBase64     string `json:"before_prepare_base64"`
	BeforeStateSHA256       string `json:"before_state_sha256"`
	BeforeStateBase64       string `json:"before_state_base64"`
	AfterStateSHA256        string `json:"after_state_sha256"`
	AfterStateBase64        string `json:"after_state_base64"`
	TransitionSHA256        string `json:"transition_sha256"`
	TransitionBase64        string `json:"transition_base64"`
	AuthorizationGeneration uint64 `json:"authorization_generation"`
	CompletedAt             string `json:"completed_at"`
}

// RecordV2 owns the exact request, response, signed receipt, signed artifact,
// verifier input chain, before/after state, and transition bytes. No accessor
// exposes its backing slices.
type RecordV2 struct {
	document recordDocumentV2
	raw      []byte
	digest   string
	seal     string
}

type verificationInputsBindingV2 struct {
	record RecordV2
	seal   string
}

// VerificationInputsV2 is a sealed view of the exact signed-verifier inputs
// retained by RecordV2. It owns no independently mutable authority: every
// accessor revalidates the enclosing canonical Record and returns a fresh
// byte slice. A zero value and a same-process corrupted value fail closed.
type VerificationInputsV2 struct {
	binding *verificationInputsBindingV2
}

type tombstoneDocumentV2 struct {
	Schema                  string `json:"schema"`
	PrincipalID             string `json:"principal_id"`
	IdempotencyKey          string `json:"idempotency_key"`
	StateNamespace          string `json:"state_namespace"`
	PrincipalBindingSHA256  string `json:"principal_binding_sha256"`
	Operation               string `json:"operation"`
	TransitionOperation     string `json:"transition_operation"`
	MutationRequestSHA256   string `json:"mutation_request_sha256"`
	MutationResponseSHA256  string `json:"mutation_response_sha256"`
	SignedReceiptSHA256     string `json:"signed_receipt_sha256"`
	ArtifactType            string `json:"artifact_type"`
	ArtifactSHA256          string `json:"artifact_sha256"`
	BeforeStateSHA256       string `json:"before_state_sha256"`
	AfterStateSHA256        string `json:"after_state_sha256"`
	TransitionSHA256        string `json:"transition_sha256"`
	AuthorizationGeneration uint64 `json:"authorization_generation"`
	CompletedAt             string `json:"completed_at"`
}

// TombstoneV2 permanently occupies a KeyV2 after replay bytes are retired.
type TombstoneV2 struct {
	document tombstoneDocumentV2
	raw      []byte
	digest   string
	seal     string
}

type SlotKindV2 string

const (
	SlotMissingV2   SlotKindV2 = "MISSING"
	SlotRecordV2    SlotKindV2 = "RECORD"
	SlotTombstoneV2 SlotKindV2 = "TOMBSTONE"
)

// SlotV2 is returned only while the store's key barrier is held.
type SlotV2 struct {
	kind      SlotKindV2
	record    RecordV2
	tombstone TombstoneV2
}

type OutcomeKindV2 string

const (
	OutcomeAppliedV2     OutcomeKindV2 = "APPLIED"
	OutcomeReplayV2      OutcomeKindV2 = "EXACT_REPLAY"
	OutcomeConflictV2    OutcomeKindV2 = "CONFLICT"
	OutcomeGoneV2        OutcomeKindV2 = "GONE"
	OutcomeNotFoundV2    OutcomeKindV2 = "NOT_FOUND"
	OutcomeUnavailableV2 OutcomeKindV2 = "UNAVAILABLE"
)

// ResolveOutcomeV2 is immutable. Exact outcomes carry an independently
// validated RecordV2; Gone may carry the matching TombstoneV2.
type ResolveOutcomeV2 struct {
	kind      OutcomeKindV2
	record    RecordV2
	tombstone TombstoneV2
	seal      string
}

// ProtectedVerificationFieldsV2 must come from the authoritative policy read
// performed by TransactionV2. It is not accepted as an Engine argument because
// a pre-transaction snapshot would race revocation, re-binding, or Trust-floor
// advancement. The endpoint still authenticates AuthenticatedCallV2, while the
// Store locks current authorization policy through commit/rollback.
//
// State/Audience CAS fields are intentionally absent. Engine derives those
// from the canonical request and the authoritative StateV2 read inside the
// same linearizable transaction.
type ProtectedVerificationFieldsV2 struct {
	PrincipalID                      string
	AuthorizedStateNamespace         string
	AuthorizedPrincipalBindingSHA256 string
	CurrentAuthorizationGeneration   uint64
	MinimumAnchorTrustSequence       uint64
	MinimumStateSequence             uint64
	TrustRaw                         []byte
	TrustPin                         string
}

type protectedVerificationBindingV2 struct {
	fields   ProtectedVerificationFieldsV2
	trustRaw []byte
	seal     string
}

// ProtectedVerificationV2 snapshots protected audience/trust policy.
type ProtectedVerificationV2 struct {
	binding *protectedVerificationBindingV2
}

// AuthenticatedCallFieldsV2 contains only an authenticated stable principal.
// It deliberately contains no caller-selectable clock, authorization,
// audience, Trust, CAS, or replay facts; TransactionV2 loads those facts from
// authoritative storage while holding their revision locks.
type AuthenticatedCallFieldsV2 struct {
	PrincipalID string
}

type authenticatedCallBindingV2 struct {
	fields AuthenticatedCallFieldsV2
	seal   string
}

type AuthenticatedCallV2 struct{ binding *authenticatedCallBindingV2 }

type signingContextBindingV2 struct {
	startedAt time.Time
	seal      string
}

// SigningContextV2 is constructed only by Engine after a protected clock read
// inside the transaction. Factory may read but cannot construct or mutate it.
type SigningContextV2 struct{ binding *signingContextBindingV2 }

// ResultMaterialFieldsV2 contains the exact bytes generated once for a new
// transition. BeforeCheckpointRaw and (for Finalize) BeforePrepareRaw are kept
// so a historical exact replay can run the same signed verifier again.
type ResultMaterialFieldsV2 struct {
	CanonicalRequestRaw  []byte
	CanonicalResponseRaw []byte
	SignedReceiptRaw     []byte
	ArtifactRaw          []byte
	BeforeCheckpointRaw  []byte
	BeforePrepareRaw     []byte
}

type resultMaterialBindingV2 struct {
	requestRaw          []byte
	responseRaw         []byte
	receiptRaw          []byte
	artifactRaw         []byte
	beforeCheckpointRaw []byte
	beforePrepareRaw    []byte
	seal                string
}

// ResultMaterialV2 is an immutable exact-byte snapshot.
type ResultMaterialV2 struct{ binding *resultMaterialBindingV2 }

// ResultFactoryV2 is invoked only after a missing key has been transactionally
// reserved and authoritative StateV2 has been locked. Exact replay never calls
// it, preventing accidental re-signing or timestamp regeneration.
type ResultFactoryV2 func(context.Context, StateV2, []byte, SigningContextV2) (ResultMaterialV2, error)

// TransactionalStoreV2 is a security boundary, not a convenience repository.
// WithLinearizableKeyTransaction MUST:
//   - start one backend transaction and acquire a stable barrier for key before
//     invoking fn, including when no row exists;
//   - use the same barrier for Execute and Resolve;
//   - hold all key/state locks until synchronous commit or rollback;
//   - atomically publish State + immutable Record + Transition in one commit;
//   - never expose a reservation or partial publish after rollback/crash;
//   - return nil only after a known synchronous commit; return
//     ErrCommitUnknown when the commit acknowledgement is lost and the caller
//     cannot know whether all effects committed.
//
// A process-local mutex does not satisfy this cross-process contract. A real
// implementation needs a unique reservation row/advisory lock plus a locked
// authoritative state row in one serializable/linearizable database or
// consensus transaction.
type TransactionalStoreV2 interface {
	WithLinearizableKeyTransaction(context.Context, KeyV2, func(TransactionV2) error) error
}

// TransactionV2 methods are valid only inside their owning callback.
type TransactionV2 interface {
	// LoadProtectedVerificationForShare must read current authorization,
	// principal mapping, Trust snapshot/pin/floors, and rollback floor from
	// authoritative storage and hold the relevant revision locks until commit or
	// rollback. A pre-transaction snapshot is not conforming.
	LoadProtectedVerificationForShare(context.Context, AuthenticatedCallV2) (ProtectedVerificationV2, error)
	// ProtectedNow returns an authoritative monotonic/database clock value. New
	// execution reads it before and after Factory; replay reads it freshly. Every
	// call MUST read the current protected clock with bounded staleness and UTC
	// microsecond precision. Two successful reads in one transaction MUST be
	// nondecreasing and reflect elapsed wall time. PostgreSQL implementations
	// must use clock_timestamp() or an equivalent protected source; now(),
	// transaction_timestamp(), and other transaction-frozen values are forbidden.
	// It is not a caller-supplied wall clock.
	ProtectedNow(context.Context) (time.Time, error)
	LookupSlot(context.Context, KeyV2) (SlotV2, error)
	ReserveMissingKey(context.Context, KeyV2) error
	LoadStateForUpdate(context.Context, string) (StateV2, error)
	// AssertStateVersionAncestor proves through the immutable state-transition
	// index that historical is the exact ancestor of current. Comparing only
	// sequence numbers is insufficient and can replay a fork as HTTP 200.
	AssertStateVersionAncestor(context.Context, StateV2, StateV2) error
	Publish(context.Context, StateV2, StateV2, RecordV2, TransitionV2) error
}

var (
	// ErrPreCommitUnavailable proves no callback commit was attempted.
	ErrPreCommitUnavailable = errors.New("finality exact ledger v2 pre-commit unavailable")
	// ErrCommitUnknown means the transaction may have committed but its
	// acknowledgement was lost. The caller must Resolve the exact key and must
	// not run ResultFactory or sign again.
	ErrCommitUnknown = errors.New("finality exact ledger v2 commit unknown")
	// ErrStateCASConflict means the exact expected state lost the state CAS.
	ErrStateCASConflict = errors.New("finality exact ledger v2 state cas conflict")
	// ErrStoreInvariant means the backend violated the transaction contract.
	ErrStoreInvariant = errors.New("finality exact ledger v2 store invariant violated")
)

type FailureClass string

const (
	FailureCanonical    FailureClass = "ANCHOR_EXACT_LEDGER_V2_CANONICAL_INVALID"
	FailureBinding      FailureClass = "ANCHOR_EXACT_LEDGER_V2_BINDING_INVALID"
	FailureVerification FailureClass = "ANCHOR_EXACT_LEDGER_V2_VERIFICATION_INVALID"
	FailureInvariant    FailureClass = "ANCHOR_EXACT_LEDGER_V2_INVARIANT_INVALID"
	FailureInternal     FailureClass = "ANCHOR_EXACT_LEDGER_V2_INTERNAL_UNAVAILABLE"
)

type Failure struct{ Class FailureClass }

func (e *Failure) Error() string    { return "finality anchor exact ledger v2 failed: " + string(e.Class) }
func fail(class FailureClass) error { return &Failure{Class: class} }

func ClassOf(err error) FailureClass {
	var failure *Failure
	if errors.As(err, &failure) && failure != nil {
		return failure.Class
	}
	return FailureInternal
}
