package finalityanchorwitnessworkflowauthorityv2

import (
	"context"
	"errors"
)

const (
	EffectPayloadSchemaV2 = "w2cpay.finality-anchor-witness-workflow-effect.v2"
	EffectReceiptSchemaV2 = "w2cpay.finality-anchor-witness-workflow-receipt.v2"
	EffectOperationV2     = "advance-finality-journal"
	MaximumPayloadV2      = 32 << 10
)

var (
	ErrPayloadInvariantV2 = errors.New("finality anchor witness workflow payload invariant")
	ErrHandleInvariantV2  = errors.New("finality anchor witness workflow handle invariant")
	ErrReceiptInvariantV2 = errors.New("finality anchor witness workflow receipt invariant")
	ErrResultInvariantV2  = errors.New("finality anchor witness workflow result invariant")
)

// EffectPayloadFieldsV2 is comparator data established at the protected
// effect-authorization creation boundary. Record/outcome hashes intentionally
// do not appear: those facts do not exist yet and are bound by the later
// workflow receipt.
type EffectPayloadFieldsV2 struct {
	Schema                       string `json:"schema"`
	BusinessRootID               string `json:"business_root_id"`
	EffectID                     string `json:"effect_id"`
	IntentID                     string `json:"intent_id"`
	DurableIntentSHA256          string `json:"durable_intent_sha256"`
	MutationRequestSHA256        string `json:"mutation_request_sha256"`
	OperationID                  string `json:"operation_id"`
	OperationKind                string `json:"operation_kind"`
	TargetAggregateID            string `json:"target_aggregate_id"`
	ExpectedAggregateVersion     uint64 `json:"expected_aggregate_version"`
	ExpectedAggregateStateSHA256 string `json:"expected_aggregate_state_sha256"`
	NextAggregateVersion         uint64 `json:"next_aggregate_version"`
	NextAggregateStateSHA256     string `json:"next_aggregate_state_sha256"`
}

type payloadBindingV2 struct {
	fields EffectPayloadFieldsV2
	raw    []byte
	sha    string
}

// EffectPayloadV2 is sealed canonical comparator evidence, not execution
// authority.
type EffectPayloadV2 struct{ binding *payloadBindingV2 }

type handleBindingV2 struct {
	businessRootID string
	effectID       string
	seal           string
}

// EffectHandleV2 is the sole caller locator accepted by a future protected
// Store. It carries no payload or execution permit.
type EffectHandleV2 struct{ binding *handleBindingV2 }

type EffectReceiptFieldsV2 struct {
	Schema                         string `json:"schema"`
	BusinessRootID                 string `json:"business_root_id"`
	EffectID                       string `json:"effect_id"`
	IntentID                       string `json:"intent_id"`
	DurableIntentSHA256            string `json:"durable_intent_sha256"`
	MutationRequestSHA256          string `json:"mutation_request_sha256"`
	PayloadSHA256                  string `json:"payload_sha256"`
	RecordSHA256                   string `json:"record_sha256"`
	StoredConsumptionOutcomeSHA256 string `json:"stored_consumption_outcome_sha256"`
	ConsumedFenceSHA256            string `json:"consumed_fence_sha256"`
	TargetAggregateID              string `json:"target_aggregate_id"`
	PreviousAggregateVersion       uint64 `json:"previous_aggregate_version"`
	PreviousAggregateStateSHA256   string `json:"previous_aggregate_state_sha256"`
	AppliedAggregateVersion        uint64 `json:"applied_aggregate_version"`
	AppliedAggregateStateSHA256    string `json:"applied_aggregate_state_sha256"`
	AppliedAt                      string `json:"applied_at"`
}

type receiptBindingV2 struct {
	fields EffectReceiptFieldsV2
	raw    []byte
	sha    string
}

// EffectReceiptV2 is immutable exact replay evidence. It does not authorize a
// second transition or any external delivery.
type EffectReceiptV2 struct{ binding *receiptBindingV2 }

type ResultStatusV2 string

const (
	ResultAppliedExactV2   ResultStatusV2 = "APPLIED_EXACT"
	ResultManualConflictV2 ResultStatusV2 = "MANUAL_CONFLICT"
	ResultUnavailableV2    ResultStatusV2 = "UNAVAILABLE"
	ResultUnknownCommitV2  ResultStatusV2 = "UNKNOWN_COMMIT"
)

type resultBindingV2 struct {
	status  ResultStatusV2
	receipt EffectReceiptV2
	seal    string
}

type ResultV2 struct{ binding *resultBindingV2 }

// StoreV2 is intentionally a single authority operation. Implementations must
// independently reload the authoritative facts; the handle is only a locator.
type StoreV2 interface {
	ApplyOrResolve(context.Context, EffectHandleV2) ResultV2
}
