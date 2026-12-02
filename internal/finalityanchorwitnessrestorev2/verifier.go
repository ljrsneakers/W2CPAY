package finalityanchorwitnessrestorev2

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
)

var (
	ErrControllerConflictV2      = errors.New("restore controller authority conflict")
	ErrControllerUnavailableV2   = errors.New("restore controller verifier unavailable")
	ErrControllerCommitUnknownV2 = errors.New("restore controller reconciliation commit unknown")
	ErrControllerStoreV2         = errors.New("restore controller store invariant")
)

// ControllerVerificationSelectorV2 is comparator-only identity derived from
// the signed evidence. It never carries a caller-selected public key or clock.
type ControllerVerificationSelectorV2 struct {
	DeploymentRootID    string
	PrincipalID         string
	ExternalIncarnation uint64
	ControllerKeyID     string
	ManifestSHA256      string
	AttestationSHA256   string
	AttestationRaw      []byte
}

// LockedControllerAuthorityV2 is supplied only inside the Store callback while
// the current key pointer and restore incarnation remain locked.
type LockedControllerAuthorityV2 struct {
	ControllerKeyID         string
	ControllerKeyGeneration uint64
	PublicKey               ed25519.PublicKey
	VerifiedAtUnixMicros    uint64
}

// TransactionalControllerVerifierStoreV2 must invoke fn synchronously exactly
// once, persist only the exact verified value returned by fn, and hold all
// authority locks through a synchronous commit or rollback. A nil outer error
// means the exact reconciliation commit is known successful. It must never
// retry fn. Commit ambiguity must wrap ErrControllerCommitUnknownV2.
type TransactionalControllerVerifierStoreV2 interface {
	WithCurrentControllerAuthorityV2(
		ctx context.Context,
		selector ControllerVerificationSelectorV2,
		fn func(LockedControllerAuthorityV2) (VerifiedControllerAttestationV2, error),
	) (VerifiedControllerAttestationV2, error)
}

type ControllerVerifierV2 struct {
	store TransactionalControllerVerifierStoreV2
}

func NewControllerVerifierV2(store TransactionalControllerVerifierStoreV2) (*ControllerVerifierV2, error) {
	if store == nil {
		return nil, ErrControllerStoreV2
	}
	return &ControllerVerifierV2{store: store}, nil
}

func (v *ControllerVerifierV2) VerifyAndRecordV2(ctx context.Context, attestation ControllerAttestationV2) (VerifiedControllerAttestationV2, error) {
	if v == nil || v.store == nil || ctx == nil {
		return VerifiedControllerAttestationV2{}, ErrControllerStoreV2
	}
	selector, err := ControllerVerificationSelectorFromAttestationV2(attestation)
	if err != nil {
		return VerifiedControllerAttestationV2{}, ErrControllerConflictV2
	}
	fields, err := attestation.FieldsV2()
	if err != nil {
		return VerifiedControllerAttestationV2{}, ErrControllerConflictV2
	}

	gate := newControllerCallbackGateV2()
	stored, storeErr := v.store.WithCurrentControllerAuthorityV2(ctx, selector, func(authority LockedControllerAuthorityV2) (VerifiedControllerAttestationV2, error) {
		return gate.invokeV2(func() (VerifiedControllerAttestationV2, error) {
			if authority.ControllerKeyGeneration == 0 || authority.ControllerKeyID != fields.ControllerKeyID || len(authority.PublicKey) != ed25519.PublicKeySize || authority.VerifiedAtUnixMicros == 0 {
				return VerifiedControllerAttestationV2{}, ErrControllerConflictV2
			}
			return VerifyControllerAttestationV2(attestation, authority.ControllerKeyID, authority.PublicKey, authority.VerifiedAtUnixMicros)
		})
	})
	gate.closeV2()
	gate.waitV2()

	if errors.Is(storeErr, ErrControllerCommitUnknownV2) {
		return VerifiedControllerAttestationV2{}, ErrControllerCommitUnknownV2
	}
	exact, callbackResult, callbackErr := gate.snapshotV2()
	if !exact {
		return VerifiedControllerAttestationV2{}, ErrControllerCommitUnknownV2
	}
	if callbackErr != nil {
		// A conforming Store rolled this transaction back. If it swallowed the
		// callback error and returned nil, commit outcome cannot be trusted.
		if storeErr == nil {
			return VerifiedControllerAttestationV2{}, ErrControllerCommitUnknownV2
		}
		return VerifiedControllerAttestationV2{}, classifyControllerErrorV2(storeErr)
	}
	if storeErr != nil {
		return VerifiedControllerAttestationV2{}, classifyControllerErrorV2(storeErr)
	}
	if !sameVerifiedControllerAttestationV2(callbackResult, stored) {
		return VerifiedControllerAttestationV2{}, ErrControllerCommitUnknownV2
	}
	return stored, nil
}

func ControllerVerificationSelectorFromAttestationV2(attestation ControllerAttestationV2) (ControllerVerificationSelectorV2, error) {
	fields, err := attestation.FieldsV2()
	if err != nil {
		return ControllerVerificationSelectorV2{}, ErrRestoreManifestV2
	}
	manifest, err := ParseCanonicalReconciliationManifestV2(fields.ManifestRaw)
	if err != nil {
		return ControllerVerificationSelectorV2{}, ErrRestoreManifestV2
	}
	manifestFields, err := manifest.FieldsV2()
	if err != nil {
		return ControllerVerificationSelectorV2{}, ErrRestoreManifestV2
	}
	attestationRaw, err := attestation.CanonicalCopyV2()
	if err != nil {
		return ControllerVerificationSelectorV2{}, ErrRestoreManifestV2
	}
	attestationSHA, err := attestation.SHA256V2()
	if err != nil {
		return ControllerVerificationSelectorV2{}, ErrRestoreManifestV2
	}
	return ControllerVerificationSelectorV2{
		DeploymentRootID: manifestFields.DeploymentRootID, PrincipalID: manifestFields.PrincipalID,
		ExternalIncarnation: manifestFields.ExternalIncarnation,
		ControllerKeyID:     fields.ControllerKeyID, ManifestSHA256: fields.ManifestSHA256,
		AttestationSHA256: attestationSHA, AttestationRaw: append([]byte(nil), attestationRaw...),
	}, nil
}

func classifyControllerErrorV2(err error) error {
	switch {
	case errors.Is(err, ErrControllerCommitUnknownV2):
		return ErrControllerCommitUnknownV2
	case errors.Is(err, ErrControllerConflictV2):
		return ErrControllerConflictV2
	case errors.Is(err, ErrControllerStoreV2):
		return ErrControllerStoreV2
	default:
		return ErrControllerUnavailableV2
	}
}

func sameVerifiedControllerAttestationV2(left, right VerifiedControllerAttestationV2) bool {
	lm, lk, la, lt, le := left.SnapshotV2()
	rm, rk, ra, rt, re := right.SnapshotV2()
	if le != nil || re != nil || lk != rk || la != ra || lt != rt {
		return false
	}
	ls, le := lm.SHA256V2()
	rs, re := rm.SHA256V2()
	return le == nil && re == nil && ls == rs
}

type controllerCallbackGateV2 struct {
	mu        sync.Mutex
	cond      *sync.Cond
	closed    bool
	attempts  int
	inFlight  int
	violation bool
	result    VerifiedControllerAttestationV2
	err       error
}

func newControllerCallbackGateV2() *controllerCallbackGateV2 {
	g := &controllerCallbackGateV2{}
	g.cond = sync.NewCond(&g.mu)
	return g
}

func (g *controllerCallbackGateV2) invokeV2(fn func() (VerifiedControllerAttestationV2, error)) (result VerifiedControllerAttestationV2, err error) {
	g.mu.Lock()
	g.attempts++
	if g.closed || g.attempts != 1 {
		g.violation = true
		g.mu.Unlock()
		return VerifiedControllerAttestationV2{}, ErrControllerStoreV2
	}
	g.inFlight++
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		if recovered := recover(); recovered != nil {
			g.violation = true
			g.inFlight--
			g.cond.Broadcast()
			g.mu.Unlock()
			panic(recovered)
		}
		g.result, g.err = result, err
		g.inFlight--
		g.cond.Broadcast()
		g.mu.Unlock()
	}()
	return fn()
}

func (g *controllerCallbackGateV2) closeV2() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}

func (g *controllerCallbackGateV2) waitV2() {
	g.mu.Lock()
	for g.inFlight != 0 {
		g.cond.Wait()
	}
	g.mu.Unlock()
}

func (g *controllerCallbackGateV2) snapshotV2() (bool, VerifiedControllerAttestationV2, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closed && g.attempts == 1 && !g.violation && g.inFlight == 0, g.result, g.err
}
