package finalityanchorwitnesshttpv2

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"
)

type fakePromotionExecutorV3 struct {
	private  ed25519.PrivateKey
	err      error
	calls    int
	request  finalityanchorwitnesspromotionv3.AdvanceRequestV3
	lifetime uint64
}

func (f *fakePromotionExecutorV3) AdvanceV3(_ context.Context, request finalityanchorwitnesspromotionv3.AdvanceRequestV3, lifetime uint64) (finalityanchorwitnesspromotionv3.AdvanceReceiptV3, error) {
	f.calls++
	f.request = request
	f.lifetime = lifetime
	if f.err != nil {
		return finalityanchorwitnesspromotionv3.AdvanceReceiptV3{}, f.err
	}
	return finalityanchorwitnesspromotionv3.NewAdvanceReceiptV3(request, "witness.key.http.1", 100, 100+lifetime, f.private)
}

func promotionRequestRawV3(t *testing.T, principal string) []byte {
	t.Helper()
	value, err := finalityanchorwitnesspromotionv3.NewAdvanceRequestV3(finalityanchorwitnesspromotionv3.AdvanceRequestFieldsV3{
		DeploymentRootID: "deployment.witness.primary", PrincipalID: principal,
		ExternalIncarnation: 12, PreviousClusterEpoch: 7, NewClusterEpoch: 8,
		PreviousAuthorizationGeneration: 8, NewAuthorizationGeneration: 9,
		RestoreManifestSHA256: strings.Repeat("a", 64), NonceSHA256: strings.Repeat("b", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := value.CanonicalCopyV3()
	return raw
}

func TestHandlerV3PromotionEndpointBindsAuthenticatedPrincipalV3(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	promoter := &fakePromotionExecutorV3{private: private}
	executor := &fakeFencedMutationExecutorV3{}
	base, leaf := handlerV3Fixture(t, executor, PermitAdvanceGenerationV3)
	handler, err := NewHandlerV3WithPromotion(base.base.registry, executor, promoter, 500, base.base.config)
	if err != nil {
		t.Fatal(err)
	}
	response := serveCandidateRequestV3(t, handler, leaf, AdvanceGenerationPathV3, promotionRequestRawV3(t, testPrincipalID))
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.Bytes())
	}
	receipt, err := finalityanchorwitnesspromotionv3.ParseCanonicalAdvanceReceiptV3(response.Body.Bytes())
	fields, fieldsErr := receipt.FieldsV3()
	if err != nil || fieldsErr != nil || fields.WitnessKeyID != "witness.key.http.1" || promoter.calls != 1 || promoter.lifetime != 500 {
		t.Fatalf("receipt=%+v parse=%v fields=%v calls=%d lifetime=%d", fields, err, fieldsErr, promoter.calls, promoter.lifetime)
	}
}

func TestHandlerV3PromotionFailsClosedV3(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	for name, test := range map[string]struct {
		err  error
		want int
	}{
		"conflict":    {finalityanchorwitnesspromotionv3.ErrAdvanceConflictV3, http.StatusConflict},
		"unknown":     {finalityanchorwitnesspromotionv3.ErrAdvanceCommitUnknownV3, http.StatusServiceUnavailable},
		"unavailable": {finalityanchorwitnesspromotionv3.ErrAdvanceUnavailableV3, http.StatusServiceUnavailable},
		"invariant":   {finalityanchorwitnesspromotionv3.ErrAdvanceStoreInvariantV3, http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			promoter := &fakePromotionExecutorV3{private: private, err: test.err}
			executor := &fakeFencedMutationExecutorV3{}
			base, leaf := handlerV3Fixture(t, executor, PermitAdvanceGenerationV3)
			handler, err := NewHandlerV3WithPromotion(base.base.registry, executor, promoter, 500, base.base.config)
			if err != nil {
				t.Fatal(err)
			}
			response := serveCandidateRequestV3(t, handler, leaf, AdvanceGenerationPathV3, promotionRequestRawV3(t, testPrincipalID))
			if response.Code != test.want || response.Body.Len() != 0 {
				t.Fatalf("status=%d want=%d body=%q", response.Code, test.want, response.Body.Bytes())
			}
		})
	}
	base, leaf := handlerV3Fixture(t, &fakeFencedMutationExecutorV3{}, PermitAdvanceGenerationV3)
	response := serveCandidateRequestV3(t, base, leaf, AdvanceGenerationPathV3, promotionRequestRawV3(t, testPrincipalID))
	if response.Code != http.StatusNotFound {
		t.Fatalf("unconfigured promotion status=%d", response.Code)
	}
	if _, err := NewHandlerV3WithPromotion(base.base.registry, &fakeFencedMutationExecutorV3{}, nil, 500, base.base.config); !errors.Is(err, ErrConfigurationV2) {
		t.Fatalf("nil promoter error=%v", err)
	}
}

func TestHandlerV3PromotionRejectsWrongPrincipalAndPermissionV3(t *testing.T) {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	promoter := &fakePromotionExecutorV3{private: private}
	executor := &fakeFencedMutationExecutorV3{}
	base, leaf := handlerV3Fixture(t, executor, PermitAdvanceGenerationV3)
	handler, _ := NewHandlerV3WithPromotion(base.base.registry, executor, promoter, 500, base.base.config)
	response := serveCandidateRequestV3(t, handler, leaf, AdvanceGenerationPathV3, promotionRequestRawV3(t, "principal.other"))
	if response.Code != http.StatusBadRequest || promoter.calls != 0 {
		t.Fatalf("wrong principal status=%d calls=%d", response.Code, promoter.calls)
	}

	deniedBase, deniedLeaf := handlerV3Fixture(t, executor, PermitPrepareV2|PermitFinalizeV2|PermitResolveV2)
	denied, _ := NewHandlerV3WithPromotion(deniedBase.base.registry, executor, promoter, 500, deniedBase.base.config)
	response = serveCandidateRequestV3(t, denied, deniedLeaf, AdvanceGenerationPathV3, promotionRequestRawV3(t, testPrincipalID))
	if response.Code != http.StatusForbidden || promoter.calls != 0 {
		t.Fatalf("permission status=%d calls=%d", response.Code, promoter.calls)
	}
}
