package finalityanchorwitnesshafencepgv3

import (
	"bytes"
	"context"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshafencev3"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshttpv2"
)

type ConfigV3 struct {
	PrincipalID string
}

// ExecutorV3 owns the only pool and factories used for fenced mutation. It
// constructs a new request-scoped fenced Store and Engine for every call; it
// never caches a generation decision or retries Execute.
type ExecutorV3 struct {
	call            finalityanchorexactledgerv2.AuthenticatedCallV2
	prepareFactory  finalityanchorexactledgerv2.ResultFactoryV2
	finalizeFactory finalityanchorexactledgerv2.ResultFactoryV2
	principalID     string
	storeFactory    fencedStoreFactoryV3
}

type fencedStoreFactoryV3 func(
	finalityanchorexactledgerpgv2.FenceExpectationV3,
) (finalityanchorexactledgerv2.TransactionalStoreV2, error)

func New(
	pool *pgxpool.Pool,
	config ConfigV3,
	prepareFactory finalityanchorexactledgerv2.ResultFactoryV2,
	finalizeFactory finalityanchorexactledgerv2.ResultFactoryV2,
) (*ExecutorV3, error) {
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: config.PrincipalID},
	)
	if err != nil || pool == nil || prepareFactory == nil || finalizeFactory == nil {
		return nil, finalityanchorwitnesshttpv2.ErrConfigurationV2
	}
	fields, err := call.FieldsV2()
	if err != nil || fields.PrincipalID != config.PrincipalID {
		return nil, finalityanchorwitnesshttpv2.ErrConfigurationV2
	}
	executor := &ExecutorV3{
		call: call, prepareFactory: prepareFactory,
		finalizeFactory: finalizeFactory, principalID: fields.PrincipalID,
	}
	executor.storeFactory = func(
		expectation finalityanchorexactledgerpgv2.FenceExpectationV3,
	) (finalityanchorexactledgerv2.TransactionalStoreV2, error) {
		return finalityanchorexactledgerpgv2.NewFencedStoreV3(
			pool,
			finalityanchorexactledgerpgv2.ConfigV2{
				PrincipalID: executor.principalID,
				Mode:        finalityanchorexactledgerpgv2.ModeMutatorV2,
			},
			expectation,
		)
	}
	return executor, nil
}

func (executor *ExecutorV3) ExecuteFencedMutationV3(
	ctx context.Context,
	authenticatedPrincipal string,
	envelope finalityanchorwitnesshafencev3.EnvelopeV3,
	operation string,
	canonicalRequest []byte,
) (finalityanchorexactledgerv2.ResolveOutcomeV2, error) {
	if executor == nil || executor.storeFactory == nil || ctx == nil || authenticatedPrincipal != executor.principalID {
		return finalityanchorexactledgerv2.ResolveOutcomeV2{}, finalityanchorwitnesshttpv2.ErrFencedMutationInvariantV3
	}
	requestRaw := append([]byte(nil), canonicalRequest...)
	request, err := finalityanchorexactresultv2.ParseCanonicalRequestV2(requestRaw)
	fields, fieldsErr := envelope.FieldsV3()
	envelopeRequest, envelopeErr := envelope.MutationRequestV2()
	requestDigest, digestErr := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil || fieldsErr != nil || envelopeErr != nil || digestErr != nil ||
		request.Operation != operation || fields.MutationRequestSHA256 != requestDigest ||
		!bytes.Equal(envelopeRequest, requestRaw) {
		return finalityanchorexactledgerv2.ResolveOutcomeV2{}, finalityanchorwitnesshttpv2.ErrFencedMutationInvariantV3
	}
	store, err := executor.storeFactory(
		finalityanchorexactledgerpgv2.FenceExpectationV3{
			DeploymentRootID: fields.DeploymentRootID, ClusterEpoch: fields.ClusterEpoch,
			AuthorizationGeneration: fields.AuthorizationGeneration,
			Operation:               operation, MutationRequestSHA256: requestDigest,
		},
	)
	if err != nil {
		return finalityanchorexactledgerv2.ResolveOutcomeV2{}, finalityanchorwitnesshttpv2.ErrFencedMutationInvariantV3
	}
	engine, err := finalityanchorexactledgerv2.NewEngineV2(store)
	if err != nil {
		return finalityanchorexactledgerv2.ResolveOutcomeV2{}, finalityanchorwitnesshttpv2.ErrFencedMutationInvariantV3
	}
	factory := executor.prepareFactory
	if operation == finalityanchorexactresultv2.OperationFinalize {
		factory = executor.finalizeFactory
	} else if operation != finalityanchorexactresultv2.OperationPrepare {
		return finalityanchorexactledgerv2.ResolveOutcomeV2{}, finalityanchorwitnesshttpv2.ErrFencedMutationInvariantV3
	}
	return engine.Execute(ctx, executor.call, requestRaw, factory)
}

var _ finalityanchorwitnesshttpv2.FencedMutationExecutorV3 = (*ExecutorV3)(nil)
