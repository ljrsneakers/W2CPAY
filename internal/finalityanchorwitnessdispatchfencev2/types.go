package finalityanchorwitnessdispatchfencev2

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

const (
	FenceSpecSchemaV2      = "w2cpay.finality-anchor-witness-dispatch-fence-spec.v2"
	FenceIdentitySchemaV2  = "w2cpay.finality-anchor-witness-dispatch-fence-identity.v2"
	ConsumedFenceSchemaV2  = "w2cpay.finality-anchor-witness-dispatch-fence-consumption.v2"
	FencePhaseArmedV2      = "ARMED"
	FencePhaseConsumedV2   = "CONSUMED"
	MaximumFenceDocumentV2 = 16 << 10
	FencePreWireBudgetV2   = 70 * time.Second
	// FenceArmBudgetV2 bounds only the durable Arm transaction. A known Arm
	// commit is followed by a fresh remaining-budget check before delegation.
	FenceArmBudgetV2 = 10 * time.Second
	// FencePostArmBudgetV2 reserves the delegate's bounded acquisition slice
	// plus dispatch's immutable 55-second callback admission threshold.
	FencePostArmBudgetV2       = 60 * time.Second
	maximumInteroperableUintV2 = uint64(^uint64(0) >> 1)
)

// FenceSpecFieldsV2 is an exact comparator view. It contains every scalar in
// dispatch CurrentEndpointSelectorV2 and no additional caller authority.
type FenceSpecFieldsV2 struct {
	DurableIntentSHA256           string
	IntentID                      string
	EffectID                      string
	PrincipalID                   string
	WitnessNamespace              string
	Operation                     string
	IdempotencyKey                string
	MutationRequestSHA256         string
	WitnessEndpointManifestSHA256 string
	WitnessPolicyRevision         uint64
}

type fenceSpecDocumentV2 struct {
	Schema                        string `json:"schema"`
	DurableIntentSHA256           string `json:"durable_intent_sha256"`
	IntentID                      string `json:"intent_id"`
	EffectID                      string `json:"effect_id"`
	PrincipalID                   string `json:"principal_id"`
	WitnessNamespace              string `json:"witness_namespace"`
	Operation                     string `json:"operation"`
	IdempotencyKey                string `json:"idempotency_key"`
	MutationRequestSHA256         string `json:"mutation_request_sha256"`
	WitnessEndpointManifestSHA256 string `json:"witness_endpoint_manifest_sha256"`
	WitnessPolicyRevision         uint64 `json:"witness_policy_revision"`
}

type fenceSpecBindingV2 struct {
	document fenceSpecDocumentV2
	raw      []byte
	digest   string
	seal     string
}

type FenceSpecV2 struct{ binding *fenceSpecBindingV2 }

// ProtectedArmAuthorityFieldsV2 is accepted only from an Arm Store adapter
// after independently loading and locking current durable intent, effect,
// policy, and endpoint authority. CurrentWitnessPolicySHA256 is protected
// authority absent from the caller selector.
type ProtectedArmAuthorityFieldsV2 struct {
	DurableIntentSHA256           string
	IntentID                      string
	EffectID                      string
	PrincipalID                   string
	WitnessNamespace              string
	Operation                     string
	IdempotencyKey                string
	MutationRequestSHA256         string
	WitnessEndpointManifestSHA256 string
	WitnessPolicyRevision         uint64
	CurrentWitnessPolicySHA256    string
}

type protectedArmAuthorityBindingV2 struct {
	fields ProtectedArmAuthorityFieldsV2
	seal   string
}

type ProtectedArmAuthorityV2 struct {
	binding *protectedArmAuthorityBindingV2
}

// ArmedFenceFieldsV2 is the permanent exact fence identity. Phase is a
// separate durable column/state and is deliberately not part of this identity.
type ArmedFenceFieldsV2 struct {
	FenceSpecFieldsV2
	CurrentWitnessPolicySHA256 string
}

type fenceIdentityDocumentV2 struct {
	Schema                        string `json:"schema"`
	DurableIntentSHA256           string `json:"durable_intent_sha256"`
	IntentID                      string `json:"intent_id"`
	EffectID                      string `json:"effect_id"`
	PrincipalID                   string `json:"principal_id"`
	WitnessNamespace              string `json:"witness_namespace"`
	Operation                     string `json:"operation"`
	IdempotencyKey                string `json:"idempotency_key"`
	MutationRequestSHA256         string `json:"mutation_request_sha256"`
	WitnessEndpointManifestSHA256 string `json:"witness_endpoint_manifest_sha256"`
	WitnessPolicyRevision         uint64 `json:"witness_policy_revision"`
	CurrentWitnessPolicySHA256    string `json:"current_witness_policy_sha256"`
}

type armedFenceBindingV2 struct {
	document fenceIdentityDocumentV2
	raw      []byte
	digest   string
	seal     string
}

// ArmedFenceV2 means the exact mutation may already have been sent. It never
// proves that a physical wire attempt occurred.
type ArmedFenceV2 struct{ binding *armedFenceBindingV2 }

type ArmDispositionV2 string

const (
	ArmInsertNewArmedV2      ArmDispositionV2 = "NEW_ARMED"
	ArmInsertExistingArmedV2 ArmDispositionV2 = "EXISTING_ARMED"
)

type armSlotBindingV2 struct {
	disposition ArmDispositionV2
	fence       ArmedFenceV2
	seal        string
}

type ArmSlotV2 struct{ binding *armSlotBindingV2 }

// TransactionalArmStoreV2 invokes fn exactly once, synchronously, and in one
// authoritative transaction; it never retries, overlaps, or retains fn after
// return. It obeys the FenceArmBudgetV2-derived context and holds the three
// permanent uniqueness domains through synchronous commit/rollback, and gives
// commit ambiguity classification priority. A missing row is not negative
// proof after a competing insert. CONSUMED is permanent terminal conflict, not
// EXISTING_ARMED. Nil means known commit; ordinary callback/Store error means
// known rollback; any possible commit must return ErrCommitUnknownV2 even when
// joined with another error. Cleanup may use only a detached, separately
// bounded Store-owned completion context and must finish before return.
type TransactionalArmStoreV2 interface {
	WithLinearizableFenceArm(context.Context, FenceSpecV2, func(ArmTransactionV2) error) error
}

type ArmTransactionV2 interface {
	LoadCurrentArmAuthorityForUpdate(context.Context, FenceSpecV2) (ProtectedArmAuthorityV2, error)
	// InsertOrLoadArmedFence may report EXISTING_ARMED only for an exact row
	// whose durable phase is still ARMED. A CONSUMED slot is permanent terminal
	// state and must return ErrFenceConflictV2; it can never be projected back
	// into an ArmedFenceV2 or used to mint/recover a permit.
	InsertOrLoadArmedFence(context.Context, ArmedFenceV2) (ArmSlotV2, error)
}

type ArmStatusV2 string

const (
	ArmKnownNewPermitV2 ArmStatusV2 = "KNOWN_NEW_ARMED_PERMIT"
	ArmExistingExactV2  ArmStatusV2 = "EXISTING_ARMED_RESOLVE_ONLY"
	ArmConflictManualV2 ArmStatusV2 = "CONFLICT_MANUAL"
	ArmUnavailableV2    ArmStatusV2 = "UNAVAILABLE"
	ArmUnknownV2        ArmStatusV2 = "UNKNOWN"
)

type armResultBindingV2 struct {
	status    ArmStatusV2
	fence     ArmedFenceV2
	permit    ArmedDispatchPermitV2
	lifecycle *storeCallbackGateV2
	seal      string
}

type ArmResultV2 struct{ binding *armResultBindingV2 }

type armedDispatchPermitStateV2 struct {
	engine      *ArmEngineV2
	fenceSHA256 string
	mac         string
	consumed    atomic.Uint32
	lifecycle   *storeCallbackGateV2
}

// ArmedDispatchPermitV2 is the second process-local one-shot gate. Copies
// share one atomic state and it is minted only after NEW_ARMED has a known
// successful outer commit.
type ArmedDispatchPermitV2 struct{ state *armedDispatchPermitStateV2 }

type ArmEngineV2 struct {
	store           TransactionalArmStoreV2
	processSecret   [32]byte
	afterGateClosed func()
}

// ArmedEndpointStoreV2 must be constructor-bound to exactly one trusted
// ArmEngineV2, expose that pointer through BoundArmEngineV2, and first call
// that engine's ConsumePermitForFenceV2(permit, fence), before any database,
// endpoint, provider, or other early-return path. It then,
// in its own transaction, exact-loads and locks the supplied ARMED fence plus
// the current endpoint authority before invoking fn. A missing, CONSUMED,
// partial, or mismatched fence returns with zero callbacks after burning the
// permit. An invalid or spent permit also returns with zero callbacks. It keeps every lock through
// synchronous callback completion, never retries, and returns the callback's
// private error by exact identity. Merely parsing an ARMED fence can never
// authorize another callback.
type ArmedEndpointStoreV2 interface {
	BoundArmEngineV2() *ArmEngineV2
	WithArmedCurrentEndpointForDispatch(
		context.Context,
		ArmedFenceV2,
		ArmedDispatchPermitV2,
		func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error,
	) error
}

// FencedCurrentEndpointStoreV2 implements dispatch CurrentEndpointStoreV2 by
// arming durably, then delegating the exact ARMED + unconsumed second gate to
// the current-endpoint transaction.
type FencedCurrentEndpointStoreV2 struct {
	armer         *ArmEngineV2
	delegate      ArmedEndpointStoreV2
	preWireBudget time.Duration
	armBudget     time.Duration
	postArmBudget time.Duration
	afterArm      func()
}

// ConsumptionExpectationFieldsV2 is derived only from a seal-revalidated
// StoredConsumptionV2. It is a comparator, never proof of a database join.
type ConsumptionExpectationFieldsV2 struct {
	IntentID                       string
	DurableIntentSHA256            string
	IntentSHA256                   string
	EffectID                       string
	PrincipalID                    string
	StateNamespace                 string
	Operation                      string
	IdempotencyKey                 string
	MutationRequestSHA256          string
	WitnessEndpointPolicySHA256    string
	WitnessPolicyRevision          uint64
	RecordSHA256                   string
	StoredConsumptionOutcomeSHA256 string
}

type consumptionExpectationBindingV2 struct {
	fields ConsumptionExpectationFieldsV2
	seal   string
}

type ConsumptionExpectationV2 struct {
	binding *consumptionExpectationBindingV2
}

type ConsumedFenceFieldsV2 struct {
	ArmedFenceFieldsV2
	RecordSHA256                   string
	StoredConsumptionOutcomeSHA256 string
}

type consumedFenceDocumentV2 struct {
	Schema                         string `json:"schema"`
	FenceIdentitySHA256            string `json:"fence_identity_sha256"`
	RecordSHA256                   string `json:"record_sha256"`
	StoredConsumptionOutcomeSHA256 string `json:"stored_consumption_outcome_sha256"`
}

type consumedFenceBindingV2 struct {
	armed    ArmedFenceV2
	document consumedFenceDocumentV2
	raw      []byte
	digest   string
	seal     string
}

type ConsumedFenceV2 struct{ binding *consumedFenceBindingV2 }

type ConsumptionFenceKindV2 string

const (
	ConsumptionFenceArmedV2    ConsumptionFenceKindV2 = FencePhaseArmedV2
	ConsumptionFenceConsumedV2 ConsumptionFenceKindV2 = FencePhaseConsumedV2
)

type consumptionFenceSlotBindingV2 struct {
	kind     ConsumptionFenceKindV2
	armed    ArmedFenceV2
	consumed ConsumedFenceV2
	seal     string
}

type ConsumptionFenceSlotV2 struct {
	binding *consumptionFenceSlotBindingV2
}

// TransactionalConsumptionStoreV2 invokes fn exactly once and synchronously in
// one authoritative transaction; it never retries, overlaps, or retains fn
// after return. It independently loads and locks the exact admission
// consumption join first and the existing fence last, after the shared
// runtime/advisory/root/effect/authority barriers, and holds both plus
// permanent intent/effect/(principal,idempotency) barriers through synchronous
// commit or rollback. It exposes no absent or 404 result. ARMED may advance
// only to CONSUMED; exact CONSUMED is idempotent and every mismatch is an
// invariant/conflict. Nil means known commit; ordinary callback/Store error
// means known rollback; any possible commit must return ErrCommitUnknownV2
// with classification priority. Cleanup must use a detached bounded Store-owned
// context, complete before return, and never invoke caller or resolver callbacks.
type TransactionalConsumptionStoreV2 interface {
	WithLinearizableFenceConsumption(
		context.Context,
		ConsumptionExpectationV2,
		func(ConsumptionTransactionV2) error,
	) error
}

type ConsumptionTransactionV2 interface {
	// LoadExactStoredConsumptionForUpdate must precede the fence-row load. The
	// Store independently reconstructs the complete authoritative admission
	// join; the caller expectation is only a comparator.
	LoadExactStoredConsumptionForUpdate(
		context.Context,
		ConsumptionExpectationV2,
	) (finalityanchorwitnessadmissionv2.StoredConsumptionV2, error)
	// LoadFenceForConsumptionForUpdate is the last row-family lock.
	LoadFenceForConsumptionForUpdate(context.Context, ConsumptionExpectationV2) (ConsumptionFenceSlotV2, error)
	ConsumeArmedFence(
		context.Context,
		ArmedFenceV2,
		finalityanchorwitnessadmissionv2.StoredConsumptionV2,
	) (ConsumedFenceV2, error)
}

type ConsumptionStatusV2 string

const (
	ConsumptionKnownNewV2       ConsumptionStatusV2 = "KNOWN_NEW_CONSUMED"
	ConsumptionExistingExactV2  ConsumptionStatusV2 = "EXISTING_EXACT_CONSUMED"
	ConsumptionConflictManualV2 ConsumptionStatusV2 = "CONFLICT_MANUAL"
	ConsumptionUnavailableV2    ConsumptionStatusV2 = "UNAVAILABLE"
	ConsumptionUnknownV2        ConsumptionStatusV2 = "UNKNOWN"
)

type consumptionResultBindingV2 struct {
	status    ConsumptionStatusV2
	consumed  ConsumedFenceV2
	lifecycle *storeCallbackGateV2
	seal      string
}

type ConsumptionResultV2 struct{ binding *consumptionResultBindingV2 }

type ConsumptionResolverV2 struct {
	store            TransactionalConsumptionStoreV2
	afterGateClosed  func()
	afterStoreReturn func()
}

var (
	ErrPreCommitUnavailableV2  = errors.New("witness dispatch fence v2 pre-commit unavailable")
	ErrCommitUnknownV2         = errors.New("witness dispatch fence v2 commit unknown")
	ErrFenceConflictV2         = errors.New("witness dispatch fence v2 conflict")
	ErrStoreInvariantV2        = errors.New("witness dispatch fence v2 store invariant")
	ErrPermitInvalidV2         = errors.New("witness dispatch fence v2 armed permit invalid")
	ErrPermitSpentV2           = errors.New("witness dispatch fence v2 armed permit spent")
	ErrPermitNotSerializableV2 = errors.New("witness dispatch fence v2 armed permit is not serializable")
	ErrPreWireBudgetV2         = errors.New("witness dispatch fence v2 insufficient pre-wire budget")
)
