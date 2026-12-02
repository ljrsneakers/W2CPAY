package finalityanchorwitnessintentv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
)

const zeroDigestFixtureV2 = "0000000000000000000000000000000000000000000000000000000000000000"

type intentFixtureV2 struct {
	spec       IntentSpecV2
	authority  ProtectedIntentAuthorityV2
	manifest   EndpointManifestV2
	requestRaw []byte
	effectID   string
	principal  string
	intentID   string
}

func newIntentFixtureV2(
	t *testing.T,
	intentID string,
	effectSeed string,
	principal string,
	principalBindingSeed string,
	namespace string,
	idempotencyKey string,
	requestID string,
) intentFixtureV2 {
	t.Helper()
	principalBinding := digestFixtureV2(principalBindingSeed)
	evidence, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch:         7,
			CurrentFloorSHA256:   digestFixtureV2("current-floor-" + requestID),
			NextEpoch:            8,
			NextFloorSHA256:      digestFixtureV2("next-floor-" + requestID),
			HandoffReceiptSHA256: digestFixtureV2("handoff-" + requestID),
			PendingStateSHA256:   digestFixtureV2("pending-" + requestID),
			TransitionOperation:  "commit-bundle",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(
		finalityanchorexactresultv2.RequestV2{
			Schema:                       finalityanchorexactresultv2.RequestSchemaV2,
			RequestID:                    requestID,
			IdempotencyKey:               idempotencyKey,
			Operation:                    finalityanchorexactresultv2.OperationPrepare,
			StateNamespace:               namespace,
			PrincipalBindingSHA256:       principalBinding,
			ExpectedStateSequence:        11,
			ExpectedCheckpointSHA256:     digestFixtureV2("checkpoint-" + requestID),
			ExpectedPendingPrepareSHA256: zeroDigestFixtureV2,
			EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			EvidenceSHA256:               digestBytesFixtureV2(evidence),
			Evidence:                     evidence,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	effectID := digestFixtureV2(effectSeed)
	spec, err := NewIntentSpecV2(IntentSpecFieldsV2{
		IntentID: intentID, EffectID: effectID, PrincipalID: principal,
		CanonicalRequestRaw: requestRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := NewEndpointManifestV2(endpointManifestFieldsFixtureV2(principal, namespace))
	if err != nil {
		t.Fatal(err)
	}
	requestSHA, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := NewProtectedIntentAuthorityV2(ProtectedIntentAuthorityFieldsV2{
		PrincipalID: principal, AuthorizedEffectID: effectID,
		AuthorizedStateNamespace:         namespace,
		AuthorizedPrincipalBindingSHA256: principalBinding,
		AllowedOperation:                 finalityanchorexactresultv2.OperationPrepare,
		AuthorizedIdempotencyKey:         idempotencyKey,
		AuthorizedMutationRequestSHA256:  requestSHA,
		CurrentPolicyRevision:            19, CurrentWitnessPolicySHA256: digestFixtureV2("witness-policy"),
		EndpointManifest: manifest,
	})
	if err != nil {
		t.Fatal(err)
	}
	return intentFixtureV2{
		spec: spec, authority: authority, manifest: manifest, requestRaw: requestRaw,
		effectID: effectID, principal: principal, intentID: intentID,
	}
}

func endpointManifestFieldsFixtureV2(principal, namespace string) EndpointManifestFieldsV2 {
	return EndpointManifestFieldsV2{
		HTTPSAuthority: "witness.example:443", ServerName: "witness.example",
		ALPN: RequiredALPNV2, ServerSPKISHA256: digestFixtureV2("server-spki"),
		ServerCABundleSHA256: digestFixtureV2("canonical-ca-der-bundle"), ServerCAGeneration: 7,
		ClientPrincipalID: principal, ClientCertificateSPKISHA256: digestFixtureV2("client-spki-" + principal),
		ClientSPKIMappingGeneration: 9, WitnessNamespace: namespace,
		WitnessPolicySHA256: digestFixtureV2("witness-policy"),
		PreparePath:         RequiredPreparePathV2, FinalizePath: RequiredFinalizePathV2,
		ResolvePath: RequiredResolvePathV2,
	}
}

func digestFixtureV2(value string) string {
	return digestBytesFixtureV2([]byte(value))
}

func digestBytesFixtureV2(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

type memoryIntentStoreV2 struct {
	mu sync.Mutex

	authority ProtectedIntentAuthorityV2
	rows      map[string][]byte
	effects   map[string]string
	requests  map[string]string

	nextBeforeError error
	nextOuterError  error
	commitOnError   bool
	blockNext       bool
	blockEntered    chan struct{}
	blockRelease    chan struct{}

	transactionCalls int
	authorityLoads   int
	insertCalls      int
}

type memoryIntentTransactionV2 struct {
	store     *memoryIntentStoreV2
	authority ProtectedIntentAuthorityV2
	rows      map[string][]byte
	effects   map[string]string
	requests  map[string]string
}

func newMemoryIntentStoreV2(authority ProtectedIntentAuthorityV2) *memoryIntentStoreV2 {
	return &memoryIntentStoreV2{
		authority: authority, rows: map[string][]byte{}, effects: map[string]string{},
		requests: map[string]string{},
	}
}

func (store *memoryIntentStoreV2) WithLinearizableIntentCreation(
	ctx context.Context,
	_ IntentSpecV2,
	fn func(TransactionV2) error,
) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.transactionCalls++
	if ctx == nil || ctx.Err() != nil {
		return context.Canceled
	}
	if store.nextBeforeError != nil {
		err := store.nextBeforeError
		store.nextBeforeError = nil
		return err
	}
	tx := &memoryIntentTransactionV2{
		store: store, authority: store.authority, rows: cloneRawMapFixtureV2(store.rows),
		effects: cloneStringMapFixtureV2(store.effects), requests: cloneStringMapFixtureV2(store.requests),
	}
	if err := fn(tx); err != nil {
		return err
	}
	if store.blockNext {
		store.blockNext = false
		close(store.blockEntered)
		<-store.blockRelease
	}
	outerErr, commit := store.nextOuterError, store.commitOnError
	store.nextOuterError, store.commitOnError = nil, false
	if outerErr == nil || commit {
		store.rows, store.effects, store.requests = tx.rows, tx.effects, tx.requests
	}
	return outerErr
}

func (tx *memoryIntentTransactionV2) LoadCurrentIntentAuthorityForUpdate(
	ctx context.Context,
	_ IntentSpecV2,
) (ProtectedIntentAuthorityV2, error) {
	if ctx == nil || ctx.Err() != nil {
		return ProtectedIntentAuthorityV2{}, context.Canceled
	}
	tx.store.authorityLoads++
	return tx.authority, nil
}

func (tx *memoryIntentTransactionV2) InsertOrLoadResolveOnlyIntent(
	ctx context.Context,
	candidate DurableIntentV2,
) (IntentSlotV2, error) {
	if ctx == nil || ctx.Err() != nil {
		return IntentSlotV2{}, context.Canceled
	}
	tx.store.insertCalls++
	fields, err := candidate.FieldsV2()
	if err != nil {
		return IntentSlotV2{}, ErrStoreInvariantV2
	}
	raw, err := candidate.CanonicalCopyV2()
	if err != nil {
		return IntentSlotV2{}, ErrStoreInvariantV2
	}
	if err := tx.validateAssociationsV2(); err != nil {
		return IntentSlotV2{}, err
	}
	if existingRaw, ok := tx.rows[fields.IntentID]; ok {
		if !bytes.Equal(existingRaw, raw) {
			return IntentSlotV2{}, ErrIntentConflictV2
		}
		requestKey := fields.PrincipalID + "\x00" + fields.IdempotencyKey
		if tx.effects[fields.EffectID] != fields.IntentID || tx.requests[requestKey] != fields.IntentID {
			return IntentSlotV2{}, ErrStoreInvariantV2
		}
		existing, parseErr := ParseCanonicalDurableIntentV2(existingRaw)
		if parseErr != nil {
			return IntentSlotV2{}, ErrStoreInvariantV2
		}
		return NewExistingExactIntentSlotV2(existing)
	}
	if _, exists := tx.effects[fields.EffectID]; exists {
		return IntentSlotV2{}, ErrIntentConflictV2
	}
	requestKey := fields.PrincipalID + "\x00" + fields.IdempotencyKey
	if _, exists := tx.requests[requestKey]; exists {
		return IntentSlotV2{}, ErrIntentConflictV2
	}
	tx.rows[fields.IntentID] = cloneBytesV2(raw)
	tx.effects[fields.EffectID] = fields.IntentID
	tx.requests[requestKey] = fields.IntentID
	return NewKnownNewIntentSlotV2(candidate)
}

func (tx *memoryIntentTransactionV2) validateAssociationsV2() error {
	for intentID, raw := range tx.rows {
		intent, err := ParseCanonicalDurableIntentV2(raw)
		if err != nil {
			return ErrStoreInvariantV2
		}
		fields, err := intent.FieldsV2()
		if err != nil || fields.IntentID != intentID || tx.effects[fields.EffectID] != intentID ||
			tx.requests[fields.PrincipalID+"\x00"+fields.IdempotencyKey] != intentID {
			return ErrStoreInvariantV2
		}
	}
	for effectID, intentID := range tx.effects {
		raw, exists := tx.rows[intentID]
		if !exists {
			return ErrStoreInvariantV2
		}
		intent, err := ParseCanonicalDurableIntentV2(raw)
		if err != nil {
			return ErrStoreInvariantV2
		}
		fields, err := intent.FieldsV2()
		if err != nil || fields.EffectID != effectID {
			return ErrStoreInvariantV2
		}
	}
	for requestKey, intentID := range tx.requests {
		raw, exists := tx.rows[intentID]
		if !exists {
			return ErrStoreInvariantV2
		}
		intent, err := ParseCanonicalDurableIntentV2(raw)
		if err != nil {
			return ErrStoreInvariantV2
		}
		fields, err := intent.FieldsV2()
		if err != nil || fields.PrincipalID+"\x00"+fields.IdempotencyKey != requestKey {
			return ErrStoreInvariantV2
		}
	}
	return nil
}

func (store *memoryIntentStoreV2) configureUnknownV2(commit bool, err error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.nextOuterError, store.commitOnError = err, commit
}

func (store *memoryIntentStoreV2) configurePreCommitErrorV2(err error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.nextBeforeError = err
}

func (store *memoryIntentStoreV2) replaceAuthorityV2(authority ProtectedIntentAuthorityV2) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.authority = authority
}

func (store *memoryIntentStoreV2) configureBarrierV2() (<-chan struct{}, chan<- struct{}) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.blockNext = true
	store.blockEntered = make(chan struct{})
	store.blockRelease = make(chan struct{})
	return store.blockEntered, store.blockRelease
}

func (store *memoryIntentStoreV2) snapshotCountsV2() (int, int, int, int) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.transactionCalls, store.authorityLoads, store.insertCalls, len(store.rows)
}

func cloneRawMapFixtureV2(source map[string][]byte) map[string][]byte {
	clone := make(map[string][]byte, len(source))
	for key, value := range source {
		clone[key] = cloneBytesV2(value)
	}
	return clone
}

func cloneStringMapFixtureV2(source map[string]string) map[string]string {
	clone := make(map[string]string, len(source))
	for key, value := range source {
		clone[key] = value
	}
	return clone
}

func requireStatusFixtureV2(t *testing.T, result CreationResultV2, expected CreationStatusV2) {
	t.Helper()
	status, err := result.StatusV2()
	if err != nil || status != expected {
		t.Fatalf("status=%q err=%v expected=%q", status, err, expected)
	}
}

func requireNoPermitFixtureV2(t *testing.T, result CreationResultV2) {
	t.Helper()
	if _, err := result.DispatchPermitV2(); !errors.Is(err, ErrPermitInvalidV2) {
		t.Fatalf("unexpected dispatch permit: %v", err)
	}
}
