package finalityanchorwitnesspromotionv3

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrAdvanceConflictV3       = errors.New("witness generation advance conflict")
	ErrAdvanceUnavailableV3    = errors.New("witness generation advance unavailable")
	ErrAdvanceCommitUnknownV3  = errors.New("witness generation advance commit unknown")
	ErrAdvanceStoreInvariantV3 = errors.New("witness generation advance store invariant")
)

type LockedAdvanceAuthorityFieldsV3 struct {
	DeploymentRootID               string
	CurrentClusterEpoch            uint64
	CurrentAuthorizationGeneration uint64
	WitnessKeyID                   string
	Ed25519PublicKey               []byte
	DatabaseNowUnixMicros          uint64
}

type LockedAdvanceAuthorityV3 struct {
	fields LockedAdvanceAuthorityFieldsV3
	seal   [32]byte
}

func NewLockedAdvanceAuthorityV3(fields LockedAdvanceAuthorityFieldsV3) (LockedAdvanceAuthorityV3, error) {
	if !identifierV3.MatchString(fields.DeploymentRootID) || !identifierV3.MatchString(fields.WitnessKeyID) || len(fields.Ed25519PublicKey) != ed25519.PublicKeySize || fields.CurrentClusterEpoch == 0 || fields.CurrentAuthorizationGeneration == 0 || fields.DatabaseNowUnixMicros == 0 || fields.CurrentClusterEpoch > MaximumInteroperableUintV3 || fields.CurrentAuthorizationGeneration > MaximumInteroperableUintV3 || fields.DatabaseNowUnixMicros > MaximumInteroperableUintV3 {
		return LockedAdvanceAuthorityV3{}, ErrAdvanceStoreInvariantV3
	}
	fields.Ed25519PublicKey = append([]byte(nil), fields.Ed25519PublicKey...)
	return LockedAdvanceAuthorityV3{fields: fields, seal: authoritySealV3(fields)}, nil
}

func (v LockedAdvanceAuthorityV3) FieldsV3() (LockedAdvanceAuthorityFieldsV3, error) {
	if v.seal != authoritySealV3(v.fields) {
		return LockedAdvanceAuthorityFieldsV3{}, ErrAdvanceStoreInvariantV3
	}
	fields := v.fields
	fields.Ed25519PublicKey = append([]byte(nil), fields.Ed25519PublicKey...)
	return fields, nil
}

type AdvanceTransactionV3 interface {
	LoadCurrentAdvanceAuthorityForUpdateV3(context.Context, AdvanceRequestV3) (LockedAdvanceAuthorityV3, error)
	PersistAdvanceReceiptV3(context.Context, AdvanceRequestV3, AdvanceReceiptV3) error
}

type TransactionalAdvanceStoreV3 interface {
	// WithAdvanceTransactionV3 invokes callback exactly once, synchronously, in
	// one read-write transaction. nil means known synchronous commit. It MUST NOT
	// retry callback. Any error after COMMIT is sent is CommitUnknown.
	WithAdvanceTransactionV3(context.Context, AdvanceRequestV3, func(AdvanceTransactionV3) error) error
}

type SignerLeaseV3 interface {
	SignerV3() crypto.Signer
	ReleaseV3(context.Context) error
}
type ProtectedWitnessSignerProviderV3 interface {
	AcquireWitnessSignerV3(context.Context, string) (SignerLeaseV3, error)
}

type AdvanceEngineV3 struct {
	store   TransactionalAdvanceStoreV3
	signers ProtectedWitnessSignerProviderV3
}

func NewAdvanceEngineV3(store TransactionalAdvanceStoreV3, signers ProtectedWitnessSignerProviderV3) (*AdvanceEngineV3, error) {
	if store == nil || signers == nil {
		return nil, ErrAdvanceStoreInvariantV3
	}
	return &AdvanceEngineV3{store: store, signers: signers}, nil
}

func (e *AdvanceEngineV3) AdvanceV3(ctx context.Context, request AdvanceRequestV3, validForMicros uint64) (AdvanceReceiptV3, error) {
	if e == nil || e.store == nil || e.signers == nil || ctx == nil || validForMicros == 0 || validForMicros > 60_000_000 {
		return AdvanceReceiptV3{}, ErrAdvanceStoreInvariantV3
	}
	requestFields, err := request.FieldsV3()
	if err != nil {
		return AdvanceReceiptV3{}, ErrAdvanceConflictV3
	}
	gate := newCallbackGateV3()
	var receipt AdvanceReceiptV3
	storeErr := e.store.WithAdvanceTransactionV3(ctx, request, func(tx AdvanceTransactionV3) error {
		return gate.invokeV3(func() error {
			if tx == nil {
				return ErrAdvanceStoreInvariantV3
			}
			authority, loadErr := tx.LoadCurrentAdvanceAuthorityForUpdateV3(ctx, request)
			if loadErr != nil {
				return loadErr
			}
			locked, fieldsErr := authority.FieldsV3()
			if fieldsErr != nil || locked.DeploymentRootID != requestFields.DeploymentRootID || locked.CurrentClusterEpoch != requestFields.PreviousClusterEpoch || locked.CurrentAuthorizationGeneration != requestFields.PreviousAuthorizationGeneration {
				return ErrAdvanceConflictV3
			}
			if locked.DatabaseNowUnixMicros > MaximumInteroperableUintV3-validForMicros {
				return ErrAdvanceStoreInvariantV3
			}
			lease, acquireErr := e.signers.AcquireWitnessSignerV3(ctx, locked.WitnessKeyID)
			if acquireErr != nil {
				return acquireErr
			}
			if lease == nil {
				return ErrAdvanceStoreInvariantV3
			}
			released := false
			defer func() {
				if !released {
					cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), advanceCleanupBudgetV3)
					defer cancel()
					_ = lease.ReleaseV3(cleanup)
				}
			}()
			signer := lease.SignerV3()
			if signer == nil {
				return ErrAdvanceStoreInvariantV3
			}
			publicKey, ok := signer.Public().(ed25519.PublicKey)
			if !ok || len(publicKey) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(publicKey, locked.Ed25519PublicKey) != 1 {
				return ErrAdvanceStoreInvariantV3
			}
			requestRaw, _ := request.CanonicalCopyV3()
			requestSHA, _ := request.SHA256V3()
			through := locked.DatabaseNowUnixMicros + validForMicros
			preimage := receiptPreimageV3(locked.WitnessKeyID, requestSHA, requestRaw, locked.DatabaseNowUnixMicros, through)
			signature, signErr := signer.Sign(rand.Reader, preimage, crypto.Hash(0))
			if signErr != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(publicKey, preimage, signature) {
				return ErrAdvanceUnavailableV3
			}
			candidate, candidateErr := receiptFromSignatureV3(request, locked.WitnessKeyID, locked.DatabaseNowUnixMicros, through, signature)
			if candidateErr != nil {
				return candidateErr
			}
			if persistErr := tx.PersistAdvanceReceiptV3(ctx, request, candidate); persistErr != nil {
				return persistErr
			}
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), advanceCleanupBudgetV3)
			releaseErr := lease.ReleaseV3(cleanup)
			cancel()
			if releaseErr != nil {
				return ErrAdvanceCommitUnknownV3
			}
			released = true
			receipt = candidate
			return nil
		})
	})
	gate.closeV3()
	gate.waitV3()
	exact, callbackErr := gate.snapshotV3()
	if errors.Is(storeErr, ErrAdvanceCommitUnknownV3) || !exact || callbackErr != nil && storeErr == nil {
		return AdvanceReceiptV3{}, ErrAdvanceCommitUnknownV3
	}
	if storeErr != nil {
		return AdvanceReceiptV3{}, classifyAdvanceErrorV3(storeErr)
	}
	if callbackErr != nil {
		return AdvanceReceiptV3{}, classifyAdvanceErrorV3(callbackErr)
	}
	if _, err := receipt.FieldsV3(); err != nil {
		return AdvanceReceiptV3{}, ErrAdvanceCommitUnknownV3
	}
	return receipt, nil
}

const advanceCleanupBudgetV3 = 5 * time.Second

func receiptFromSignatureV3(request AdvanceRequestV3, key string, at, through uint64, signature []byte) (AdvanceReceiptV3, error) {
	raw, err := request.CanonicalCopyV3()
	if err != nil {
		return AdvanceReceiptV3{}, err
	}
	sha, _ := request.SHA256V3()
	doc := AdvanceReceiptFieldsV3{Schema: AdvanceReceiptSchemaV3, WitnessKeyID: key, AdvanceRequestSHA256: sha, AdvanceRequestBase64: base64.RawURLEncoding.EncodeToString(raw), WitnessAppliedAtUnixMicros: at, EvidenceValidThroughUnixMicros: through, SignatureBase64: base64.RawURLEncoding.EncodeToString(signature)}
	encoded, err := json.Marshal(doc)
	if err != nil {
		return AdvanceReceiptV3{}, ErrPromotionEvidenceV3
	}
	return ParseCanonicalAdvanceReceiptV3(encoded)
}
func authoritySealV3(f LockedAdvanceAuthorityFieldsV3) [32]byte {
	return sha256.Sum256(append([]byte(fmt.Sprintf("AUTHORITY\x00%s\x00%d\x00%d\x00%s\x00%d\x00", f.DeploymentRootID, f.CurrentClusterEpoch, f.CurrentAuthorizationGeneration, f.WitnessKeyID, f.DatabaseNowUnixMicros)), f.Ed25519PublicKey...))
}
func classifyAdvanceErrorV3(err error) error {
	if errors.Is(err, ErrAdvanceConflictV3) {
		return ErrAdvanceConflictV3
	}
	if errors.Is(err, ErrAdvanceCommitUnknownV3) {
		return ErrAdvanceCommitUnknownV3
	}
	if errors.Is(err, ErrAdvanceStoreInvariantV3) {
		return ErrAdvanceStoreInvariantV3
	}
	return ErrAdvanceUnavailableV3
}

type callbackGateV3 struct {
	mu          sync.Mutex
	closed      bool
	attempts    int
	inFlight    int
	violation   bool
	callbackErr error
	condition   *sync.Cond
}

func newCallbackGateV3() *callbackGateV3 {
	g := &callbackGateV3{}
	g.condition = sync.NewCond(&g.mu)
	return g
}
func (g *callbackGateV3) invokeV3(fn func() error) (err error) {
	g.mu.Lock()
	g.attempts++
	if g.closed || g.attempts != 1 {
		g.violation = true
		g.mu.Unlock()
		return ErrAdvanceStoreInvariantV3
	}
	g.inFlight++
	g.mu.Unlock()
	defer func() {
		recovered := recover()
		g.mu.Lock()
		if recovered != nil {
			g.violation = true
		}
		g.callbackErr = err
		g.inFlight--
		g.condition.Broadcast()
		g.mu.Unlock()
		if recovered != nil {
			panic(recovered)
		}
	}()
	return fn()
}
func (g *callbackGateV3) closeV3() {
	g.mu.Lock()
	g.closed = true
	if g.inFlight > 0 {
		g.violation = true
	}
	g.mu.Unlock()
}
func (g *callbackGateV3) waitV3() {
	g.mu.Lock()
	for g.inFlight > 0 {
		g.condition.Wait()
	}
	g.mu.Unlock()
}
func (g *callbackGateV3) snapshotV3() (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.attempts == 1 && !g.violation, g.callbackErr
}

func constantDigestEqualV3(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
