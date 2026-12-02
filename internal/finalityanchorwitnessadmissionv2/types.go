// Package finalityanchorwitnessadmissionv2 defines an isolated, non-authorizing
// local admission primitive for exact Witness records.
//
// It owns no network client, database implementation, Workflow integration, or
// payment capability. A successful Admit means only that a configured
// TransactionalStore loaded current protected authority, reverified the exact
// signed result at authoritative admission time, and synchronously committed
// its controlled consumer in the same transaction. This candidate is not a
// production authority boundary.
package finalityanchorwitnessadmissionv2

import (
	"context"
	"errors"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
)

const (
	MaximumDocumentV2        = 256 << 10
	IntentPhaseResolveOnlyV2 = "RESOLVE_ONLY"
)

type intentHandleBindingV2 struct {
	intentID string
	seal     string
}

// IntentHandleV2 is only an immutable locator for a pre-existing protected
// local intent. It contains no request, policy, effect, or authorization facts.
type IntentHandleV2 struct {
	binding *intentHandleBindingV2
}

// ResolveOnlyIntentFieldsV2 is accepted only by the transaction Store adapter
// after it reads a durable pre-network intent under lock. The adapter must
// parse the permanent base durable canonical raw, recompute its SHA256, and
// exact-join every copied scalar in that same transaction; a stored digest
// column alone is not sufficient authority.
type ResolveOnlyIntentFieldsV2 struct {
	IntentID string
	// DurableIntentSHA256 is the exact canonical DurableIntentV2 digest loaded
	// from the base durable-intent row. It is distinct from the later
	// LockedConsumptionIntentV2 seal and must never be reconstructed from an
	// observed Record or supplied by an admission caller.
	DurableIntentSHA256 string
	// EffectID is a globally unique, content-derived immutable business-effect
	// key. It must not be partitioned by the rotatable Witness principal.
	EffectID              string
	PrincipalID           string
	StateNamespace        string
	Operation             string
	IdempotencyKey        string
	CanonicalRequestRaw   []byte
	MutationRequestSHA256 string
	// ObservedRecordRaw/SHA256 are the set-once exact Record pin persisted in a
	// prior local transaction after Witness recovery and before Admit. They are
	// not supplied by the remote mutation caller at admission time.
	ObservedRecordRaw           []byte
	ObservedRecordSHA256        string
	Phase                       string
	WitnessEndpointPolicySHA256 string
	WitnessPolicyRevision       uint64
}

type resolveOnlyIntentBindingV2 struct {
	fields     ResolveOnlyIntentFieldsV2
	requestRaw []byte
	record     finalityanchorexactledgerv2.RecordV2
	seal       string
}

// ResolveOnlyIntentV2 is an immutable protected intent snapshot. Its observed
// Record pin must have been durably set once before this value is loaded;
// Record bytes alone can never create an authority-bearing intent, and
// EngineV2 has no admission path without one.
type ResolveOnlyIntentV2 struct {
	binding *resolveOnlyIntentBindingV2
}

// ProtectedPolicyFieldsV2 is accepted only by the Store-adapter constructor.
// EngineV2.Admit never accepts it, so a request caller cannot inject policy,
// Trust, rollback floors, current authorization, or time.
type ProtectedPolicyFieldsV2 struct {
	PrincipalID                      string
	AuthorizedStateNamespace         string
	AuthorizedPrincipalBindingSHA256 string
	WitnessEndpointPolicySHA256      string
	CurrentPolicyRevision            uint64
	CurrentAuthorizationGeneration   uint64
	MinimumAnchorTrustSequence       uint64
	MinimumStateSequence             uint64
	TrustRaw                         []byte
	TrustPin                         string
}

type protectedPolicyBindingV2 struct {
	fields   ProtectedPolicyFieldsV2
	trustRaw []byte
	seal     string
}

// ProtectedPolicyV2 is an immutable snapshot loaded while the admission
// transaction holds the current policy, revocation, Trust, and floor locks.
// CurrentPolicyRevision is one monotonic policy-root revision: any change to
// principal binding, authorization generation, Trust bytes/pin/sequence,
// revocation state, trust/state floors, namespace, or endpoint-policy digest
// must advance it. An intent pins the revision while that same root is locked.
type ProtectedPolicyV2 struct {
	binding *protectedPolicyBindingV2
}

type verifiedAdmissionBindingV2 struct {
	record         finalityanchorexactledgerv2.RecordV2
	intent         ResolveOnlyIntentV2
	claims         finalityanchorsignedresultv2.ClaimsV2
	artifactRaw    []byte
	before         finalityanchorexactledgerv2.StateV2
	after          finalityanchorexactledgerv2.StateV2
	verifiedAt     time.Time
	validThrough   time.Time
	policyRevision uint64
	seal           string
}

// VerifiedAdmissionV2 can be constructed only after the final current-time
// verification. TransactionV2.ConsumeVerified receives it while every
// authority lock remains held. Its accessors revalidate the seal and copy
// mutable bytes.
type VerifiedAdmissionV2 struct {
	binding *verifiedAdmissionBindingV2
}

// TransactionalStoreV2 is the authority and atomicity boundary. It MUST:
//   - start one transaction and acquire a stable barrier for key before fn;
//   - invoke fn exactly once and never transparently retry it;
//   - hold key, policy/Trust/floor, current-state, admission-journal, and
//     consumer locks through synchronous commit or rollback;
//   - enforce durable UNIQUE(intent_id), global UNIQUE(effect_id), and an
//     immutable (principal,idempotency_key)->exact request/effect bind. EffectID
//     is a content-derived immutable business-effect key: principal/SPKI
//     rotation must not create a new uniqueness domain;
//   - before Admit, retain a set-once canonical observed Record raw+SHA pin in
//     a separately committed local transaction. The pin survives a later Admit
//     rollback and cannot be replaced by caller-supplied recovery bytes;
//   - retain CONSUMED intent tombstones permanently. They must not be deleted
//     and recreated. A second/concurrent admission must fail closed without a
//     second outbox (this first candidate does not claim local exact replay);
//   - lock one policy-root row through commit. Every binding, authorization,
//     Trust, revocation, rollback-floor, namespace, or endpoint-policy change
//     must atomically advance CurrentPolicyRevision, including missing-row or
//     phantom revocations. Intent creation reads its revision under that lock;
//   - atomically commit ConsumeVerified effects and the corresponding local
//     state transition, or commit neither;
//   - return nil only after a known synchronous commit;
//   - return ErrCommitUnknownV2 if commit may have succeeded but acknowledgement
//     was lost. It must never drop that sentinel or hide it behind a joined
//     callback failure; commit ambiguity has classification priority. A caller
//     must not resubmit the mutation or assume rollback.
type TransactionalStoreV2 interface {
	WithLinearizableAdmissionTransaction(
		context.Context,
		IntentHandleV2,
		finalityanchorexactledgerv2.KeyV2,
		func(TransactionV2) error,
	) error
}

// TransactionV2 methods are valid only inside their owning callback. None of
// their values may come from the Admit caller or from a pre-transaction cache.
type TransactionV2 interface {
	// LoadResolveOnlyIntentForUpdate reads and locks the durable local intent
	// selected by handle. It must reject missing, consumed, canceled, or any
	// phase other than RESOLVE_ONLY, and must include its earlier set-once,
	// durably committed observed-Record raw+SHA pin plus the exact canonical
	// base DurableIntentV2 SHA loaded from the same protected association.
	LoadResolveOnlyIntentForUpdate(context.Context, IntentHandleV2) (ResolveOnlyIntentV2, error)
	// LoadProtectedPolicyForAdmission reads and locks the current principal
	// authorization, Trust bytes/pin, revocation revision, and rollback floors.
	LoadProtectedPolicyForAdmission(context.Context) (ProtectedPolicyV2, error)
	// LoadCurrentStateForUpdate reads and locks the current local state. The
	// namespace argument is derived from the sealed Record request.
	LoadCurrentStateForUpdate(context.Context, string) (finalityanchorexactledgerv2.StateV2, error)
	// ProtectedNow must query a current, non-transaction-frozen authoritative
	// clock on every call. Successful calls in one transaction must be
	// nondecreasing and have UTC microsecond precision. PostgreSQL now() and
	// transaction_timestamp() are not conforming.
	ProtectedNow(context.Context) (time.Time, error)
	// ConsumeVerified applies the controlled consumer effect and advances the
	// local state atomically. It MUST also transition the exact protected intent
	// to CONSUMED and persist the exact Record identity plus the consumer outbox;
	// none of those effects may commit independently. Immediately before applying,
	// its implementation MUST read its own fresh non-frozen protected clock
	// exactly once, require now >= value.VerifiedAtV2() and now strictly before
	// value.ValidThroughV2(), and atomically persist that exact now as admitted_at
	// plus value.PolicyRevisionV2(), value.DurableIntentSHA256V2(), and
	// value.LockedConsumptionIntentSHA256V2(). A PostgreSQL implementation must do the
	// clock_timestamp() read and intent/policy/state/effect/outbox CAS in one
	// atomic SQL statement, including the immutable StoredConsumptionV2 durable
	// outcome commitment; that statement is the authorization linearization
	// point. This does not prove physical COMMIT, visibility, or acknowledgement
	// occurred before ValidThrough. It must not accept either time from a caller,
	// perform network work, invoke caller callbacks, retry, or commit independently
	// of the owning transaction.
	ConsumeVerified(context.Context, VerifiedAdmissionV2) error
}

var (
	ErrPreCommitUnavailableV2   = errors.New("witness admission v2 pre-commit unavailable")
	ErrCommitUnknownV2          = errors.New("witness admission v2 commit unknown")
	ErrStateCASConflictV2       = errors.New("witness admission v2 state cas conflict")
	ErrAdmissionWindowExpiredV2 = errors.New("witness admission v2 consume authorization window expired")
	ErrConsumeClockRollbackV2   = errors.New("witness admission v2 consume clock rollback")
	ErrIntentAlreadyConsumedV2  = errors.New("witness admission v2 intent already consumed")
	ErrEffectAlreadyConsumedV2  = errors.New("witness admission v2 effect already consumed")
	ErrIntentNotFoundV2         = errors.New("witness admission v2 intent not found")
	ErrIntentConflictV2         = errors.New("witness admission v2 intent conflict")
	ErrConsumerRejectedV2       = errors.New("witness admission v2 consumer rejected")
	ErrStoreInvariantV2         = errors.New("witness admission v2 store invariant violated")
)

type FailureClassV2 string

const (
	FailureCanonicalV2     FailureClassV2 = "WITNESS_ADMISSION_V2_CANONICAL_INVALID"
	FailureIntentV2        FailureClassV2 = "WITNESS_ADMISSION_V2_INTENT_INVALID"
	FailurePolicyV2        FailureClassV2 = "WITNESS_ADMISSION_V2_POLICY_INVALID"
	FailureBindingV2       FailureClassV2 = "WITNESS_ADMISSION_V2_BINDING_INVALID"
	FailureVerificationV2  FailureClassV2 = "WITNESS_ADMISSION_V2_VERIFICATION_INVALID"
	FailureTimeV2          FailureClassV2 = "WITNESS_ADMISSION_V2_TIME_INVALID"
	FailureConsumerV2      FailureClassV2 = "WITNESS_ADMISSION_V2_CONSUMER_REJECTED"
	FailureUnavailableV2   FailureClassV2 = "WITNESS_ADMISSION_V2_UNAVAILABLE"
	FailureUnknownCommitV2 FailureClassV2 = "WITNESS_ADMISSION_V2_UNKNOWN_COMMIT"
	FailureInternalV2      FailureClassV2 = "WITNESS_ADMISSION_V2_INTERNAL_INVALID"
)

type FailureV2 struct {
	Class FailureClassV2
}

func (failure *FailureV2) Error() string {
	if failure == nil {
		return "witness admission v2 failed"
	}
	return "witness admission v2 failed: " + string(failure.Class)
}

func failV2(class FailureClassV2) error { return &FailureV2{Class: class} }

func ClassOfV2(err error) FailureClassV2 {
	var failure *FailureV2
	if errors.As(err, &failure) && failure != nil {
		return failure.Class
	}
	return FailureInternalV2
}

// EngineV2 accepts only a sealed Record at execution time. Store is captured
// once at construction and supplies all protected authority inside its txn.
type EngineV2 struct {
	store TransactionalStoreV2
}
