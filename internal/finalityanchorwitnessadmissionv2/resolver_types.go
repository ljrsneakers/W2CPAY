package finalityanchorwitnessadmissionv2

import (
	"context"
	"errors"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

const IntentPhaseConsumedV2 = "CONSUMED"

const StoredConsumptionSchemaV2 = "w2cpay.finality-anchor-witness-consumption.v2"

type ConsumptionResolutionStatusV2 string

const (
	ResolutionRolledBackResolveOnlyV2 ConsumptionResolutionStatusV2 = "ROLLED_BACK_RESOLVE_ONLY"
	ResolutionExactConsumedV2         ConsumptionResolutionStatusV2 = "EXACT_CONSUMED"
	ResolutionConflictManualV2        ConsumptionResolutionStatusV2 = "CONFLICT_MANUAL"
	ResolutionUnavailableV2           ConsumptionResolutionStatusV2 = "UNAVAILABLE"
	ResolutionUnknownV2               ConsumptionResolutionStatusV2 = "UNKNOWN"
)

// ExpectedConsumptionV2 is a sealed exact Record identity supplied only to
// select and compare a local resolution. It is not authority and cannot replace
// the independently persisted observed-Record pin held by the intent row.
type ExpectedConsumptionV2 struct {
	binding *expectedConsumptionBindingV2
}

type consumptionRecordIdentityV2 struct {
	PrincipalID           string
	IdempotencyKey        string
	StateNamespace        string
	Operation             string
	MutationRequestSHA256 string
	RecordSHA256          string
	BeforeStateSHA256     string
	AfterStateSHA256      string
}

type expectedConsumptionBindingV2 struct {
	record   finalityanchorexactledgerv2.RecordV2
	identity consumptionRecordIdentityV2
	seal     string
}

// LockedConsumptionIntentFieldsV2 is populated only by a resolver Store after
// locking an existing durable intent row and its global EffectID barrier. The
// Store must parse and hash the permanent base durable canonical raw in that
// same transaction before populating DurableIntentSHA256.
type LockedConsumptionIntentFieldsV2 struct {
	IntentID                    string
	DurableIntentSHA256         string
	EffectID                    string
	PrincipalID                 string
	StateNamespace              string
	Operation                   string
	IdempotencyKey              string
	CanonicalRequestRaw         []byte
	MutationRequestSHA256       string
	ObservedRecordRaw           []byte
	ObservedRecordSHA256        string
	Phase                       string
	WitnessEndpointPolicySHA256 string
	WitnessPolicyRevision       uint64
}

type lockedConsumptionIntentBindingV2 struct {
	fields     LockedConsumptionIntentFieldsV2
	requestRaw []byte
	record     finalityanchorexactledgerv2.RecordV2
	seal       string
}

type LockedConsumptionIntentV2 struct {
	binding *lockedConsumptionIntentBindingV2
}

// StoredConsumptionFieldsV2 is populated only from the complete durable join
// written by ConsumeVerified. Raw Record/state bytes are defensively copied and
// checked against their hashes and outbox bindings by NewStoredConsumptionV2.
type StoredConsumptionFieldsV2 struct {
	Schema   string
	IntentID string
	// DurableIntentSHA256 identifies the original canonical DurableIntentV2.
	// IntentSHA256 below independently identifies the complete locked
	// consumption-intent seal, including its observed Record and phase.
	DurableIntentSHA256         string
	IntentSHA256                string
	EffectID                    string
	PrincipalID                 string
	StateNamespace              string
	Operation                   string
	IdempotencyKey              string
	MutationRequestSHA256       string
	WitnessEndpointPolicySHA256 string
	WitnessPolicyRevision       uint64
	RecordRaw                   []byte
	RecordSHA256                string
	BeforeStateRaw              []byte
	BeforeStateSHA256           string
	AfterStateRaw               []byte
	AfterStateSHA256            string
	OutboxID                    string
	OutboxIntentID              string
	OutboxEffectID              string
	OutboxRecordSHA256          string
	OutboxPolicyRevision        uint64
	OutboxBeforeStateSHA256     string
	OutboxAfterStateSHA256      string
	OutboxPayloadRaw            []byte
	OutboxPayloadSHA256         string
	VerifiedAt                  string
	ValidThrough                string
	AdmittedAt                  string
	OutcomeSHA256               string
}

type storedConsumptionBindingV2 struct {
	fields     StoredConsumptionFieldsV2
	record     finalityanchorexactledgerv2.RecordV2
	before     finalityanchorexactledgerv2.StateV2
	after      finalityanchorexactledgerv2.StateV2
	outboxRaw  []byte
	admittedAt time.Time
	seal       string
}

// StoredConsumptionV2 is sealed exact local outcome evidence. It is
// consistency evidence only and grants neither a remote mutation nor Workflow
// authority.
type StoredConsumptionV2 struct {
	binding *storedConsumptionBindingV2
}

type consumptionResolutionBindingV2 struct {
	status ConsumptionResolutionStatusV2
	record finalityanchorexactledgerv2.RecordV2
	stored StoredConsumptionV2
	seal   string
}

// ConsumptionResolutionV2 is a sealed resolver result. Only
// ROLLED_BACK_RESOLVE_ONLY exposes the independently stored exact Record for a
// possible retry of local Admit. No status exposes a remote-mutation permit.
type ConsumptionResolutionV2 struct {
	binding *consumptionResolutionBindingV2
}

var (
	// ErrConsumptionAbsentV2 may be returned only after the resolver transaction
	// holds the existing intent/effect locks and proves there is no journal,
	// effect tombstone, state transition association, or outbox for that intent.
	ErrConsumptionAbsentV2            = errors.New("witness admission v2 exact consumption absent")
	ErrConsumptionResolutionUnknownV2 = errors.New("witness admission v2 consumption resolution unknown")
)

// ConsumptionResolverStoreV2 is a read-only local fact-resolution boundary.
// It MUST acquire the same exact KeyV2 stable barrier as Admit, invoke fn once
// without retry, and then lock the existing intent row plus the global EffectID
// barrier in the same order on the authoritative primary. Missing intent rows
// are errors, never negative proof; replicas and caches are non-conforming. A
// complete positive permanent-facts join remains exact if the closing ROLLBACK
// acknowledgement is lost because this transaction stages no write. A no-row
// RESOLVE_ONLY result does not: losing its locks without a confirmed ROLLBACK
// leaves absence unknown and cannot expose a Record for local retry.
type ConsumptionResolverStoreV2 interface {
	WithLinearizableConsumptionResolution(
		context.Context,
		IntentHandleV2,
		finalityanchorexactledgerv2.KeyV2,
		func(ConsumptionResolutionTransactionV2) error,
	) error
}

type ConsumptionResolutionTransactionV2 interface {
	// LoadExistingIntentAndEffectForUpdate must be the first transaction read.
	// It locks a non-optional existing intent row and its global EffectID barrier.
	LoadExistingIntentAndEffectForUpdate(context.Context, IntentHandleV2) (LockedConsumptionIntentV2, error)
	// LoadExactConsumptionForUpdate returns a complete, constraint-checked join.
	// ErrConsumptionAbsentV2 is valid only for a clean RESOLVE_ONLY intent under
	// the same locks. Missing/partial/mismatched rows are Store invariants.
	LoadExactConsumptionForUpdate(context.Context, LockedConsumptionIntentV2) (StoredConsumptionV2, error)
}

type ConsumptionResolverV2 struct {
	store ConsumptionResolverStoreV2
}
