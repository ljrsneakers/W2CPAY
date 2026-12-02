package finalityanchorwitnesshttpv2

import (
	"context"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
)

type backendOutcomeV2 struct {
	kind           finalityanchorexactledgerv2.OutcomeKindV2
	recordRaw      []byte
	principalID    string
	idempotencyKey string
	operation      string
	requestDigest  string
}

type backendV2 interface {
	principalIDV2() string
	executeV2(context.Context, string, []byte) (backendOutcomeV2, error)
	resolveV2(context.Context, []byte) (backendOutcomeV2, error)
}

// EngineBackendV2 is the only production-shaped backend accepted by
// NewPrincipalServiceV2. It binds one authenticated call to distinct mutator
// and resolver Engines and to distinct Prepare and Finalize factories.
type EngineBackendV2 struct {
	call            finalityanchorexactledgerv2.AuthenticatedCallV2
	mutator         *finalityanchorexactledgerv2.EngineV2
	resolver        *finalityanchorexactledgerv2.EngineV2
	prepareFactory  finalityanchorexactledgerv2.ResultFactoryV2
	finalizeFactory finalityanchorexactledgerv2.ResultFactoryV2
	principalID     string
}

func NewEngineBackendV2(
	call finalityanchorexactledgerv2.AuthenticatedCallV2,
	mutator *finalityanchorexactledgerv2.EngineV2,
	resolver *finalityanchorexactledgerv2.EngineV2,
	prepareFactory finalityanchorexactledgerv2.ResultFactoryV2,
	finalizeFactory finalityanchorexactledgerv2.ResultFactoryV2,
) (*EngineBackendV2, error) {
	fields, err := call.FieldsV2()
	if err != nil || mutator == nil || resolver == nil || mutator == resolver ||
		prepareFactory == nil || finalizeFactory == nil {
		return nil, ErrConfigurationV2
	}
	return &EngineBackendV2{
		call: call, mutator: mutator, resolver: resolver,
		prepareFactory: prepareFactory, finalizeFactory: finalizeFactory,
		principalID: fields.PrincipalID,
	}, nil
}

func (backend *EngineBackendV2) principalIDV2() string {
	if backend == nil {
		return ""
	}
	return backend.principalID
}

func (backend *EngineBackendV2) executeV2(
	ctx context.Context,
	operation string,
	requestRaw []byte,
) (backendOutcomeV2, error) {
	if backend == nil || backend.mutator == nil {
		return backendOutcomeV2{}, ErrInvariantV2
	}
	factory := backend.prepareFactory
	if operation == "finalize" {
		factory = backend.finalizeFactory
	} else if operation != "prepare" {
		return backendOutcomeV2{}, ErrInvariantV2
	}
	outcome, err := backend.mutator.Execute(ctx, backend.call, requestRaw, factory)
	if err != nil {
		return backendOutcomeV2{}, err
	}
	return freezeOutcomeV2(outcome)
}

func (backend *EngineBackendV2) resolveV2(
	ctx context.Context,
	queryRaw []byte,
) (backendOutcomeV2, error) {
	if backend == nil || backend.resolver == nil {
		return backendOutcomeV2{}, ErrInvariantV2
	}
	outcome, err := backend.resolver.Resolve(ctx, backend.call, queryRaw)
	if err != nil {
		return backendOutcomeV2{}, err
	}
	return freezeOutcomeV2(outcome)
}

func freezeOutcomeV2(
	outcome finalityanchorexactledgerv2.ResolveOutcomeV2,
) (backendOutcomeV2, error) {
	frozen := backendOutcomeV2{kind: outcome.KindV2()}
	if frozen.kind != finalityanchorexactledgerv2.OutcomeAppliedV2 &&
		frozen.kind != finalityanchorexactledgerv2.OutcomeReplayV2 {
		return frozen, nil
	}
	record, err := outcome.RecordV2()
	if err != nil {
		return backendOutcomeV2{}, ErrInvariantV2
	}
	raw, err := record.CanonicalCopyV2()
	if err != nil {
		return backendOutcomeV2{}, ErrInvariantV2
	}
	key, err := record.KeyV2()
	if err != nil {
		return backendOutcomeV2{}, ErrInvariantV2
	}
	keyFields, err := key.FieldsV2()
	if err != nil {
		return backendOutcomeV2{}, ErrInvariantV2
	}
	operation, err := record.OperationV2()
	if err != nil {
		return backendOutcomeV2{}, ErrInvariantV2
	}
	requestDigest, err := record.RequestSHA256V2()
	if err != nil {
		return backendOutcomeV2{}, ErrInvariantV2
	}
	return backendOutcomeV2{
		kind: frozen.kind, recordRaw: append([]byte(nil), raw...),
		principalID: keyFields.PrincipalID, idempotencyKey: keyFields.IdempotencyKey,
		operation: operation, requestDigest: requestDigest,
	}, nil
}

// PrincipalServiceV2 is immutable after construction. Tests in this package
// use the unexported constructor with a fake backend; production-shaped code
// can construct it only from EngineBackendV2.
type PrincipalServiceV2 struct {
	backend     backendV2
	principalID string
}

func NewPrincipalServiceV2(backend *EngineBackendV2) (*PrincipalServiceV2, error) {
	return newPrincipalServiceV2(backend)
}

func newPrincipalServiceV2(backend backendV2) (*PrincipalServiceV2, error) {
	if backend == nil || backend.principalIDV2() == "" {
		return nil, ErrConfigurationV2
	}
	return &PrincipalServiceV2{backend: backend, principalID: backend.principalIDV2()}, nil
}
