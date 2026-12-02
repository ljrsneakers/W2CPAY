package finalityanchorwitnesshafencepgv3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshafencev3"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshttpv2"
)

type unavailableStoreV3 struct{ calls int }

func (store *unavailableStoreV3) WithLinearizableKeyTransaction(
	context.Context,
	finalityanchorexactledgerv2.KeyV2,
	func(finalityanchorexactledgerv2.TransactionV2) error,
) error {
	store.calls++
	return finalityanchorexactledgerv2.ErrCommitUnknown
}

func TestExecutorV3BindsEnvelopeToRequestScopedStoreV3(t *testing.T) {
	requestRaw := canonicalFencedRequestFixtureV3(t)
	envelope, err := finalityanchorwitnesshafencev3.NewEnvelopeV3(
		"deployment.witness.primary", 31, 37, requestRaw,
	)
	if err != nil {
		t.Fatal(err)
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: "principal.candidate"},
	)
	if err != nil {
		t.Fatal(err)
	}
	store := &unavailableStoreV3{}
	var captured finalityanchorexactledgerpgv2.FenceExpectationV3
	executor := &ExecutorV3{
		call: call, principalID: "principal.candidate",
		storeFactory: func(value finalityanchorexactledgerpgv2.FenceExpectationV3) (finalityanchorexactledgerv2.TransactionalStoreV2, error) {
			captured = value
			return store, nil
		},
	}
	outcome, err := executor.ExecuteFencedMutationV3(
		context.Background(), "principal.candidate", envelope,
		finalityanchorexactresultv2.OperationPrepare, requestRaw,
	)
	digest, _ := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil || outcome.KindV2() != finalityanchorexactledgerv2.OutcomeUnavailableV2 ||
		store.calls != 1 || captured.DeploymentRootID != "deployment.witness.primary" ||
		captured.ClusterEpoch != 31 || captured.AuthorizationGeneration != 37 ||
		captured.Operation != finalityanchorexactresultv2.OperationPrepare ||
		captured.MutationRequestSHA256 != digest {
		t.Fatalf("err=%v kind=%s calls=%d captured=%+v", err, outcome.KindV2(), store.calls, captured)
	}
}

func TestExecutorV3RejectsDriftBeforeStoreV3(t *testing.T) {
	requestRaw := canonicalFencedRequestFixtureV3(t)
	envelope, err := finalityanchorwitnesshafencev3.NewEnvelopeV3("deployment.witness.primary", 3, 5, requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	call, _ := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: "principal.candidate"},
	)
	storeCalls := 0
	executor := &ExecutorV3{
		call: call, principalID: "principal.candidate",
		storeFactory: func(finalityanchorexactledgerpgv2.FenceExpectationV3) (finalityanchorexactledgerv2.TransactionalStoreV2, error) {
			storeCalls++
			return nil, errors.New("must not run")
		},
	}
	for name, test := range map[string]struct {
		principal string
		operation string
		raw       []byte
	}{
		"principal": {principal: "principal.other", operation: "prepare", raw: requestRaw},
		"operation": {principal: "principal.candidate", operation: "finalize", raw: requestRaw},
		"raw":       {principal: "principal.candidate", operation: "prepare", raw: []byte("{}")},
	} {
		t.Run(name, func(t *testing.T) {
			_, executeErr := executor.ExecuteFencedMutationV3(
				context.Background(), test.principal, envelope, test.operation, test.raw,
			)
			if !errors.Is(executeErr, finalityanchorwitnesshttpv2.ErrFencedMutationInvariantV3) {
				t.Fatalf("error=%v", executeErr)
			}
		})
	}
	if storeCalls != 0 {
		t.Fatalf("store calls=%d", storeCalls)
	}
	if _, err = New(nil, ConfigV3{PrincipalID: "principal.candidate"}, nil, nil); !errors.Is(err, finalityanchorwitnesshttpv2.ErrConfigurationV2) {
		t.Fatalf("nil configuration error=%v", err)
	}
	if _, err = New(new(pgxpool.Pool), ConfigV3{PrincipalID: "BAD"}, nil, nil); !errors.Is(err, finalityanchorwitnesshttpv2.ErrConfigurationV2) {
		t.Fatalf("invalid principal error=%v", err)
	}
}

func canonicalFencedRequestFixtureV3(t *testing.T) []byte {
	t.Helper()
	digest := func(value string) string {
		sum := sha256.Sum256([]byte(value))
		return hex.EncodeToString(sum[:])
	}
	evidence, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch: 4, CurrentFloorSHA256: digest("floor-current"),
			NextEpoch: 5, NextFloorSHA256: digest("floor-next"),
			HandoffReceiptSHA256: digest("handoff"), PendingStateSHA256: digest("pending"),
			TransitionOperation: "commit-bundle",
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := finalityanchorexactresultv2.CanonicalRequestV2(finalityanchorexactresultv2.RequestV2{
		Schema:    finalityanchorexactresultv2.RequestSchemaV2,
		RequestID: "request.fenced.pg.v3", IdempotencyKey: "idem.fenced.pg.v3",
		Operation:      finalityanchorexactresultv2.OperationPrepare,
		StateNamespace: "namespace.candidate", PrincipalBindingSHA256: digest("binding"),
		ExpectedStateSequence: 1, ExpectedCheckpointSHA256: digest("checkpoint"),
		ExpectedPendingPrepareSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
		EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256:               digest(string(evidence)), Evidence: evidence,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
