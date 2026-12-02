package finalityanchorwitnessdispatchv2

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

const (
	ServerCABundleSchemaV2          = "w2cpay.finality-anchor-witness-ca-bundle.v2"
	DispatchObservationSchemaV2     = "w2cpay.finality-anchor-witness-dispatch-observation.v2"
	MaximumServerCABundleV2         = 256 << 10
	MaximumServerCACertificatesV2   = 32
	MaximumClientCertificateChainV2 = 16
	MaximumDispatchObservationV2    = 384 << 10
	// DispatchBudgetV2 leaves a bounded pre-wire slice for a durable fence arm
	// transaction and protected endpoint acquisition before the existing
	// callback/client budget begins.
	DispatchBudgetV2        = 75 * time.Second
	MinimumCallbackBudgetV2 = 55 * time.Second
	ClientMutationBudgetV2  = 30 * time.Second
	ClientResolveBudgetV2   = 15 * time.Second
	ClientShutdownMarginV2  = 5 * time.Second
	StoreCompletionMarginV2 = 5 * time.Second
	DispatchMaxInFlightV2   = 8
)

// CurrentEndpointSelectorV2 is derived only from a seal-revalidated durable
// intent. It is a lookup comparator, never policy authority.
type CurrentEndpointSelectorV2 struct {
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

// ProtectedCurrentEndpointFieldsV2 may be supplied only by an implementation
// of CurrentEndpointStoreV2 after it locks the current policy root, revocation
// state, immutable manifest and CA generation, and client-SPKI mapping. The
// private-key handle must be stable and concurrency-safe; its provider must
// enforce a hard bounded Sign operation and cancellation. A crypto.Signer
// cannot otherwise be deep-copied or forcibly interrupted by this package.
type ProtectedCurrentEndpointFieldsV2 struct {
	CurrentPolicyRevision              uint64
	CurrentWitnessPolicySHA256         string
	CurrentServerCAGeneration          uint64
	CurrentClientSPKIMappingGeneration uint64
	EndpointManifest                   finalityanchorwitnessintentv2.EndpointManifestV2
	CanonicalServerCABundleRaw         []byte
	ClientCertificate                  tls.Certificate
}

type protectedCurrentEndpointBindingV2 struct {
	fields            ProtectedCurrentEndpointFieldsV2
	manifest          finalityanchorwitnessintentv2.EndpointManifestV2
	caBundleRaw       []byte
	clientCertificate tls.Certificate
	seal              string
}

// ProtectedCurrentEndpointV2 is a sealed exact snapshot. Its public
// constructor is for a protected Store adapter only; caller material is not
// authority merely because it can be shaped like this value.
type ProtectedCurrentEndpointV2 struct {
	binding *protectedCurrentEndpointBindingV2
}

// CurrentEndpointStoreV2 MUST revalidate and lock the durable intent row, its
// global EffectID and (principal,idempotency) associations, active effect
// authorization, current policy root/revocation state, manifest, immutable CA
// generation, and client-SPKI mapping. It MUST require every selector scalar
// and current revision/digest to match exactly. A protected pre-callback
// failure returns an error with zero callbacks. Once protected endpoint
// material is available it invokes fn exactly once while holding those locks,
// returns fn's private callback error by exact identity, and performs no
// transparent retry. Lock acquisition must have a short bounded
// timeout. Cleanup/rollback must use a detached bounded context, and neither
// caller cancellation nor callback completion may release locks early. The
// callback must never escape.
//
// DispatcherV2 consumes the one-shot permit before calling this boundary.
type CurrentEndpointStoreV2 interface {
	WithCurrentEndpointForDispatch(context.Context, CurrentEndpointSelectorV2, func(ProtectedCurrentEndpointV2) error) error
}

type DispatcherV2 struct {
	store           CurrentEndpointStoreV2
	buildClient     clientBuilderV2
	afterGateClosed func()
	dispatchBudget  time.Duration
	limit           chan struct{}

	mu        sync.Mutex
	accepting bool
	active    uint32
	drained   chan struct{}
}

type DispatchObservationFieldsV2 struct {
	DurableIntentSHA256           string
	IntentID                      string
	EffectID                      string
	PrincipalID                   string
	StateNamespace                string
	Operation                     string
	IdempotencyKey                string
	MutationRequestSHA256         string
	WitnessEndpointManifestSHA256 string
	WitnessPolicyRevision         uint64
	Completion                    string
	CanonicalRecordRaw            []byte
}

type dispatchObservationBindingV2 struct {
	document  dispatchObservationDocumentV2
	recordRaw []byte
	raw       []byte
	digest    string
	seal      string
}

// DispatchObservationV2 keeps the exact local durable-intent association and
// the exact client Record in one sealed canonical value. It is non-authorizing.
type DispatchObservationV2 struct {
	binding *dispatchObservationBindingV2
}

var (
	ErrDispatchInvalidV2 = errors.New("witness dispatch v2 invalid input")
	ErrDispatchPermitV2  = errors.New("witness dispatch v2 permit unavailable")
	ErrCurrentEndpointV2 = errors.New("witness dispatch v2 current endpoint unavailable")
	// ErrStoreFencePendingV2 and ErrStoreCommitUnknownV2 are Store-boundary
	// sentinels. A Store returns them before invoking the callback when a durable
	// dispatch fence may already be armed. Dispatcher must preserve UNKNOWN even
	// if its detached outer lease expires at the same time.
	ErrStoreFencePendingV2    = errors.New("witness dispatch v2 store fence pending")
	ErrStoreCommitUnknownV2   = errors.New("witness dispatch v2 store commit unknown")
	ErrEndpointInvariantV2    = errors.New("witness dispatch v2 endpoint invariant")
	ErrSourceInvariantV2      = errors.New("witness dispatch v2 source invariant")
	ErrDispatchUnknownV2      = errors.New("witness dispatch v2 outcome unknown")
	ErrDispatchConflictV2     = errors.New("witness dispatch v2 terminal conflict")
	ErrDispatchGoneV2         = errors.New("witness dispatch v2 terminal gone")
	ErrDispatchTerminalV2     = errors.New("witness dispatch v2 terminal failure")
	ErrObservationInvariantV2 = errors.New("witness dispatch v2 observation invariant")
	ErrNotSerializableV2      = errors.New("witness dispatch v2 protected endpoint is not serializable")
)
