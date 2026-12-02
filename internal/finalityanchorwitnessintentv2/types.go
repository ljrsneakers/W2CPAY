// Package finalityanchorwitnessintentv2 defines an isolated, non-authorizing
// durable intent-creation and process-local one-shot dispatch-gate candidate.
// It performs no network, database, Workflow, or payment action.
package finalityanchorwitnessintentv2

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
)

const (
	IntentSchemaV2           = "w2cpay.finality-anchor-witness-intent.v2"
	EndpointManifestSchemaV2 = "w2cpay.finality-anchor-witness-endpoint-manifest.v2"
	IntentPhaseResolveOnlyV2 = "RESOLVE_ONLY"
	RequiredALPNV2           = "http/1.1"
	RequiredPreparePathV2    = "/v2/prepare"
	RequiredFinalizePathV2   = "/v2/finalize"
	RequiredResolvePathV2    = "/v2/idempotency-results/resolve"
	MaximumDocumentV2        = 256 << 10
	// MaximumDurableIntentDocumentV2 includes the base64url-encoded request
	// plus the fixed canonical intent envelope. It is deliberately separate
	// from MaximumDocumentV2, which bounds the decoded request itself.
	MaximumDurableIntentDocumentV2 = 384 << 10
)

// IntentSpecFieldsV2 contains requested identity only. It carries no policy,
// endpoint authority, time, Record, or permission.
type IntentSpecFieldsV2 struct {
	IntentID            string
	EffectID            string
	PrincipalID         string
	CanonicalRequestRaw []byte
}

// IntentSpecViewV2 is a defensive, seal-revalidated comparator view for Store
// adapters. These caller-originated fields never constitute policy authority.
type IntentSpecViewV2 struct {
	IntentID               string
	EffectID               string
	PrincipalID            string
	StateNamespace         string
	Operation              string
	IdempotencyKey         string
	PrincipalBindingSHA256 string
	MutationRequestSHA256  string
	CanonicalRequestRaw    []byte
}

type intentSpecBindingV2 struct {
	intentID      string
	effectID      string
	principalID   string
	request       finalityanchorexactresultv2.RequestV2
	requestRaw    []byte
	requestSHA256 string
	seal          string
}

type IntentSpecV2 struct {
	binding *intentSpecBindingV2
}

type EndpointManifestFieldsV2 struct {
	HTTPSAuthority              string
	ServerName                  string
	ALPN                        string
	ServerSPKISHA256            string
	ServerCABundleSHA256        string
	ServerCAGeneration          uint64
	ClientPrincipalID           string
	ClientCertificateSPKISHA256 string
	ClientSPKIMappingGeneration uint64
	WitnessNamespace            string
	WitnessPolicySHA256         string
	PreparePath                 string
	FinalizePath                string
	ResolvePath                 string
}

type endpointManifestDocumentV2 struct {
	Schema                      string `json:"schema"`
	HTTPSAuthority              string `json:"https_authority"`
	ServerName                  string `json:"server_name"`
	ALPN                        string `json:"alpn"`
	ServerSPKISHA256            string `json:"server_spki_sha256"`
	ServerCABundleSHA256        string `json:"server_ca_bundle_sha256"`
	ServerCAGeneration          uint64 `json:"server_ca_generation"`
	ClientPrincipalID           string `json:"client_principal_id"`
	ClientCertificateSPKISHA256 string `json:"client_certificate_spki_sha256"`
	ClientSPKIMappingGeneration uint64 `json:"client_spki_mapping_generation"`
	WitnessNamespace            string `json:"witness_namespace"`
	WitnessPolicySHA256         string `json:"witness_policy_sha256"`
	PreparePath                 string `json:"prepare_path"`
	FinalizePath                string `json:"finalize_path"`
	ResolvePath                 string `json:"resolve_path"`
}

type endpointManifestBindingV2 struct {
	document endpointManifestDocumentV2
	raw      []byte
	digest   string
	seal     string
}

type EndpointManifestV2 struct {
	binding *endpointManifestBindingV2
}

// ProtectedIntentAuthorityFieldsV2 is accepted only by a Store adapter after
// it locks current policy, endpoint manifest, and effect-uniqueness authority.
type ProtectedIntentAuthorityFieldsV2 struct {
	PrincipalID                      string
	AuthorizedEffectID               string
	AuthorizedStateNamespace         string
	AuthorizedPrincipalBindingSHA256 string
	AllowedOperation                 string
	AuthorizedIdempotencyKey         string
	AuthorizedMutationRequestSHA256  string
	CurrentPolicyRevision            uint64
	CurrentWitnessPolicySHA256       string
	EndpointManifest                 EndpointManifestV2
}

type protectedIntentAuthorityBindingV2 struct {
	fields   ProtectedIntentAuthorityFieldsV2
	manifest EndpointManifestV2
	seal     string
}

type ProtectedIntentAuthorityV2 struct {
	binding *protectedIntentAuthorityBindingV2
}

type durableIntentDocumentV2 struct {
	Schema                        string `json:"schema"`
	Phase                         string `json:"phase"`
	IntentID                      string `json:"intent_id"`
	EffectID                      string `json:"effect_id"`
	PrincipalID                   string `json:"principal_id"`
	StateNamespace                string `json:"state_namespace"`
	Operation                     string `json:"operation"`
	IdempotencyKey                string `json:"idempotency_key"`
	MutationRequestSHA256         string `json:"mutation_request_sha256"`
	MutationRequestBase64         string `json:"mutation_request_base64"`
	WitnessEndpointManifestSHA256 string `json:"witness_endpoint_manifest_sha256"`
	WitnessPolicyRevision         uint64 `json:"witness_policy_revision"`
}

type durableIntentBindingV2 struct {
	document   durableIntentDocumentV2
	requestRaw []byte
	raw        []byte
	digest     string
	seal       string
}

// DurableIntentV2 is an immutable canonical row image. Its phase is always
// RESOLVE_ONLY from the first known commit; no MUTATING phase exists.
type DurableIntentV2 struct {
	binding *durableIntentBindingV2
}

type InsertDispositionV2 string

const (
	InsertKnownNewV2      InsertDispositionV2 = "KNOWN_NEW_INSERT"
	InsertExistingExactV2 InsertDispositionV2 = "EXACT_EXISTING"
)

type intentSlotBindingV2 struct {
	disposition InsertDispositionV2
	intent      DurableIntentV2
	seal        string
}

// IntentSlotV2 is returned by the Store after one insert-or-load operation.
// EXACT_EXISTING never grants a new process-local dispatch gate.
type IntentSlotV2 struct {
	binding *intentSlotBindingV2
}

// TransactionalStoreV2 MUST, on the authoritative primary:
//   - acquire stable IntentID, global EffectID, and (principal,idempotency)
//     barriers before fn and hold them through commit/rollback;
//   - lock the current policy root and endpoint manifest before insert;
//   - load AuthorizedEffectID and the exact request binding from a protected
//     business-effect row, never from caller-owned fields alone;
//   - require an immutable ServerCAGeneration-to-ServerCABundleSHA256 mapping;
//     changing either advances the protected policy revision and manifest;
//   - invoke fn once without transparent retry;
//   - enforce UNIQUE(intent_id), global UNIQUE(effect_id), and immutable
//     (principal,idempotency)->exact request/effect bindings;
//   - implement InsertOrLoad with a unique insert/lock that waits for any
//     competing transaction. A missing SELECT is never nonexistence proof;
//   - accept EXACT_EXISTING only after the intent row and the global effect and
//     (principal,idempotency) association rows all exist and bind one another;
//   - before either NEW or EXACT_EXISTING, validate every locked durable row
//     against both unique association sets; a missing/wrong/partial index row
//     is ErrStoreInvariantV2, never permission to mint another gate;
//   - return ErrCommitUnknownV2 when commit acknowledgement is ambiguous and
//     never hide it behind another joined error. ErrPreCommitUnavailableV2 is
//     permitted only while the adapter can prove no durable DML reached commit;
type TransactionalStoreV2 interface {
	WithLinearizableIntentCreation(context.Context, IntentSpecV2, func(TransactionV2) error) error
}

type TransactionV2 interface {
	LoadCurrentIntentAuthorityForUpdate(context.Context, IntentSpecV2) (ProtectedIntentAuthorityV2, error)
	InsertOrLoadResolveOnlyIntent(context.Context, DurableIntentV2) (IntentSlotV2, error)
}

type CreationStatusV2 string

const (
	CreationKnownNewDispatchPermitV2 CreationStatusV2 = "KNOWN_NEW_DISPATCH_PERMIT"
	CreationExistingResolveOnlyV2    CreationStatusV2 = "EXISTING_RESOLVE_ONLY"
	CreationConflictManualV2         CreationStatusV2 = "CONFLICT_MANUAL"
	CreationUnavailableV2            CreationStatusV2 = "UNAVAILABLE"
	CreationUnknownV2                CreationStatusV2 = "UNKNOWN"
)

type creationResultBindingV2 struct {
	status CreationStatusV2
	intent DurableIntentV2
	permit DispatchPermitV2
	seal   string
}

type CreationResultV2 struct {
	binding *creationResultBindingV2
}

type dispatchPermitStateV2 struct {
	creator      *CreatorV2
	intentSHA256 string
	mac          string
	consumed     atomic.Uint32
}

// DispatchPermitV2 is a process-local, non-serializable one-shot gate. Value
// copies share one atomic state. ConsumeV2 releases no request bytes and proves
// only one gate consumption, not physical wire-attempt cardinality.
type DispatchPermitV2 struct {
	state *dispatchPermitStateV2
}

type CreatorV2 struct {
	store         TransactionalStoreV2
	processSecret [32]byte
}

var (
	ErrPreCommitUnavailableV2  = errors.New("witness intent v2 pre-commit unavailable")
	ErrCommitUnknownV2         = errors.New("witness intent v2 commit unknown")
	ErrIntentConflictV2        = errors.New("witness intent v2 conflict")
	ErrStoreInvariantV2        = errors.New("witness intent v2 store invariant")
	ErrPermitInvalidV2         = errors.New("witness intent v2 dispatch permit invalid")
	ErrPermitSpentV2           = errors.New("witness intent v2 dispatch permit spent")
	ErrPermitNotSerializableV2 = errors.New("witness intent v2 dispatch permit is not serializable")
)
