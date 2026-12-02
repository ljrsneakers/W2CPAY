package finalityanchorwitnessstartupgatev3

import (
	"context"
	"errors"
	"reflect"
	"sync"

	enable "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionenablev3"
	promotion "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"
	restore "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"
)

var (
	ErrStartupDisabledV3         = errors.New("witness startup authority is not exact enabled")
	ErrStartupUnavailableV3      = errors.New("witness startup authority unavailable")
	ErrStartupAuthorityUnknownV3 = errors.New("witness startup authority outcome unknown")
	ErrStartupAssemblyV3         = errors.New("witness startup runtime assembly failed")
	ErrStartupInvariantV3        = errors.New("witness startup gate invariant")
)

type SelectorV3 struct {
	DeploymentRootID string
	PrincipalID      string
}

// EvidenceV3 is supplied by an acquired external fence lease. The sealed
// values are revalidated by the database resolver; caller values never select
// an incarnation, key, clock, policy, or signer.
type EvidenceV3 struct {
	Manifest restore.ReconciliationManifestV2
	Advance  promotion.VerifiedAdvanceV3
	Receipt  promotion.AdvanceReceiptV3
}

type EnableResolverV3 interface {
	ResolveV3(context.Context, restore.ReconciliationManifestV2, promotion.VerifiedAdvanceV3, promotion.AdvanceReceiptV3) (enable.EnableResolutionStatusV3, error)
}

// AuthorityLeaseV3 keeps the old primary, application and signer holders
// fenced for its entire lifetime. EvidenceV3 must return defensive sealed
// values from the acquired external authority, never database-local state.
// Close must be idempotent so an acknowledgement failure can be retried.
type AuthorityLeaseV3 interface {
	EvidenceV3() (EvidenceV3, error)
	Close() error
}

// AuthorityV3 MUST load a current monotonic incarnation from a source that
// cannot be rolled back with PostgreSQL. An acquisition error returns no usable
// lease. ErrStartupAuthorityUnknownV3 means acquisition may have succeeded but
// cannot be handed to a runtime until resolved by that external authority.
type AuthorityV3 interface {
	AcquireCurrentFenceV3(context.Context, SelectorV3) (AuthorityLeaseV3, error)
}

// RuntimeV3 is the complete mutation-capable runtime owned by the startup
// gate. Close must be idempotent and must synchronously stop new work, wait for
// in-flight dispatch and release every signer/HSM handle. A non-nil error means
// shutdown is not proven and the external fence must remain held.
type RuntimeV3 interface {
	Close() error
}

type GateV3 struct {
	authority AuthorityV3
	resolver  EnableResolverV3
}

type OpenedV3 struct {
	mu      sync.Mutex
	runtime RuntimeV3
	fence   AuthorityLeaseV3
	closing bool
	closed  bool
}

func NewV3(authority AuthorityV3, resolver EnableResolverV3) (*GateV3, error) {
	if nilInterfaceV3(authority) || nilInterfaceV3(resolver) {
		return nil, ErrStartupInvariantV3
	}
	return &GateV3{authority: authority, resolver: resolver}, nil
}

// OpenV3 returns only after the external fence lease is acquired and the
// current primary independently resolves the same signed evidence as
// EXACT_ENABLED. Failures before runtime assembly close the lease. If a
// partially assembled runtime cannot prove shutdown, OpenV3 returns a non-nil
// retry handle together with ErrStartupAssemblyV3 and keeps the fence held. A
// successful OpenedV3 owns both capabilities until Close.
func (g *GateV3) OpenV3(ctx context.Context, selector SelectorV3, assemble func(context.Context) (RuntimeV3, error)) (*OpenedV3, error) {
	if g == nil || nilInterfaceV3(g.authority) || nilInterfaceV3(g.resolver) || ctx == nil ||
		selector.DeploymentRootID == "" || selector.PrincipalID == "" || assemble == nil {
		return nil, ErrStartupInvariantV3
	}

	fence, err := g.authority.AcquireCurrentFenceV3(ctx, selector)
	if err != nil {
		return nil, classifyV3(err)
	}
	if nilInterfaceV3(fence) {
		return nil, ErrStartupAuthorityUnknownV3
	}
	keepFence := false
	defer func() {
		if !keepFence {
			_ = fence.Close()
		}
	}()

	evidence, err := fence.EvidenceV3()
	if err != nil {
		return nil, ErrStartupAuthorityUnknownV3
	}
	fields, err := evidence.Manifest.FieldsV2()
	if err != nil || fields.DeploymentRootID != selector.DeploymentRootID || fields.PrincipalID != selector.PrincipalID {
		return nil, ErrStartupDisabledV3
	}
	status, err := g.resolver.ResolveV3(ctx, evidence.Manifest, evidence.Advance, evidence.Receipt)
	if err != nil {
		if errors.Is(err, enable.ErrEnableCommitUnknownV3) {
			return nil, ErrStartupAuthorityUnknownV3
		}
		if errors.Is(err, enable.ErrEnableConflictV3) || errors.Is(err, enable.ErrEnableStoreInvariantV3) {
			return nil, ErrStartupDisabledV3
		}
		return nil, ErrStartupUnavailableV3
	}
	if status != enable.EnableResolutionExactEnabledV3 {
		return nil, ErrStartupDisabledV3
	}

	runtime, err := assemble(ctx)
	if err != nil || nilInterfaceV3(runtime) {
		if nilInterfaceV3(runtime) {
			return nil, ErrStartupAssemblyV3
		}
		// A partially assembled mutation runtime is still authority-bearing.
		// Transfer both capabilities to a retryable handle before attempting
		// cleanup; never release the external fence after an unproven shutdown.
		opened := &OpenedV3{runtime: runtime, fence: fence}
		keepFence = true
		if closeErr := opened.Close(); closeErr != nil {
			return opened, errors.Join(ErrStartupAssemblyV3, closeErr)
		}
		return nil, ErrStartupAssemblyV3
	}
	keepFence = true
	return &OpenedV3{runtime: runtime, fence: fence}, nil
}

func (opened *OpenedV3) RuntimeV3() (RuntimeV3, error) {
	if opened == nil {
		return nil, ErrStartupInvariantV3
	}
	opened.mu.Lock()
	defer opened.mu.Unlock()
	if opened.closing || opened.closed || nilInterfaceV3(opened.runtime) {
		return nil, ErrStartupInvariantV3
	}
	return opened.runtime, nil
}

// Close is idempotent and always proves the runtime and signer holders stopped
// before releasing the external incarnation fence. Failed runtime shutdown is
// retryable and deliberately retains the fence.
func (opened *OpenedV3) Close() error {
	if opened == nil {
		return ErrStartupInvariantV3
	}
	opened.mu.Lock()
	defer opened.mu.Unlock()
	if opened.closed {
		return nil
	}
	opened.closing = true
	if !nilInterfaceV3(opened.runtime) {
		if err := opened.runtime.Close(); err != nil {
			return err
		}
		opened.runtime = nil
	}
	if !nilInterfaceV3(opened.fence) {
		if err := opened.fence.Close(); err != nil {
			return err
		}
		opened.fence = nil
	}
	opened.closed = true
	return nil
}

func classifyV3(err error) error {
	switch {
	case errors.Is(err, ErrStartupAuthorityUnknownV3):
		return ErrStartupAuthorityUnknownV3
	case errors.Is(err, ErrStartupDisabledV3):
		return ErrStartupDisabledV3
	case errors.Is(err, ErrStartupInvariantV3):
		return ErrStartupInvariantV3
	default:
		return ErrStartupUnavailableV3
	}
}

func nilInterfaceV3(value any) bool {
	if value == nil {
		return true
	}
	kind := reflect.ValueOf(value).Kind()
	switch kind {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflect.ValueOf(value).IsNil()
	default:
		return false
	}
}
