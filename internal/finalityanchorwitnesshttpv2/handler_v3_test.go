package finalityanchorwitnesshttpv2

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshafencev3"
)

type fakeFencedMutationExecutorV3 struct {
	mu        sync.Mutex
	err       error
	calls     int
	principal string
	operation string
	raw       []byte
	fields    finalityanchorwitnesshafencev3.EnvelopeFieldsV3
}

func (executor *fakeFencedMutationExecutorV3) ExecuteFencedMutationV3(
	_ context.Context,
	principal string,
	envelope finalityanchorwitnesshafencev3.EnvelopeV3,
	operation string,
	raw []byte,
) (finalityanchorexactledgerv2.ResolveOutcomeV2, error) {
	executor.mu.Lock()
	defer executor.mu.Unlock()
	executor.calls++
	executor.principal = principal
	executor.operation = operation
	executor.raw = append([]byte(nil), raw...)
	executor.fields, _ = envelope.FieldsV3()
	return finalityanchorexactledgerv2.ResolveOutcomeV2{}, executor.err
}

func TestHandlerV3BindsEnvelopeAndAuthenticatedMutationV3(t *testing.T) {
	requestRaw := canonicalPrepareRequestV2(t, "idem.http.fenced.v3")
	envelope, err := finalityanchorwitnesshafencev3.NewEnvelopeV3(
		"deployment.witness.primary", 41, 17, requestRaw,
	)
	if err != nil {
		t.Fatal(err)
	}
	envelopeRaw, err := envelope.CanonicalCopyV3()
	if err != nil {
		t.Fatal(err)
	}
	executor := &fakeFencedMutationExecutorV3{err: ErrFencedMutationUnavailableV3}
	handler, leaf := handlerV3Fixture(t, executor, dataPlanePermissionsV2)
	response := serveCandidateRequestV3(t, handler, leaf, PreparePathV3, envelopeRaw)
	if response.Code != http.StatusServiceUnavailable || response.Body.Len() != 0 {
		t.Fatalf("status=%d body=%q", response.Code, response.Body.Bytes())
	}
	executor.mu.Lock()
	defer executor.mu.Unlock()
	if executor.calls != 1 || executor.principal != testPrincipalID ||
		executor.operation != finalityanchorexactresultv2.OperationPrepare ||
		!bytes.Equal(executor.raw, requestRaw) || executor.fields.DeploymentRootID != "deployment.witness.primary" ||
		executor.fields.ClusterEpoch != 41 || executor.fields.AuthorizationGeneration != 17 {
		t.Fatalf("unexpected fenced call: %+v", executor)
	}
}

func TestHandlerV3RejectsUnfencedAndTamperedMutationsBeforeExecutorV3(t *testing.T) {
	requestRaw := canonicalPrepareRequestV2(t, "idem.http.fenced.reject.v3")
	envelope, err := finalityanchorwitnesshafencev3.NewEnvelopeV3("deployment.witness.primary", 2, 3, requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	envelopeRaw, err := envelope.CanonicalCopyV3()
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), envelopeRaw...)
	tampered[len(tampered)-2] ^= 1
	executor := &fakeFencedMutationExecutorV3{}
	handler, leaf := handlerV3Fixture(t, executor, dataPlanePermissionsV2)
	for name, test := range map[string]struct {
		path string
		body []byte
	}{
		"raw-v2-on-v3":  {path: PreparePathV3, body: requestRaw},
		"tampered":      {path: PreparePathV3, body: tampered},
		"legacy-mutate": {path: PreparePathV2, body: requestRaw},
	} {
		t.Run(name, func(t *testing.T) {
			response := serveCandidateRequestV3(t, handler, leaf, test.path, test.body)
			want := http.StatusBadRequest
			if test.path == PreparePathV2 {
				want = http.StatusNotFound
			}
			if response.Code != want || response.Body.Len() != 0 {
				t.Fatalf("status=%d want=%d body=%q", response.Code, want, response.Body.Bytes())
			}
		})
	}
	executor.mu.Lock()
	defer executor.mu.Unlock()
	if executor.calls != 0 {
		t.Fatalf("executor calls=%d", executor.calls)
	}
}

func TestHandlerV3ErrorClassificationAndHistoricalResolveV3(t *testing.T) {
	requestRaw := canonicalPrepareRequestV2(t, "idem.http.fenced.errors.v3")
	envelope, err := finalityanchorwitnesshafencev3.NewEnvelopeV3("deployment.witness.primary", 7, 9, requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	envelopeRaw, err := envelope.CanonicalCopyV3()
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		err  error
		want int
	}{
		"conflict":    {err: ErrFencedMutationConflictV3, want: http.StatusConflict},
		"unavailable": {err: ErrFencedMutationUnavailableV3, want: http.StatusServiceUnavailable},
		"deadline":    {err: context.DeadlineExceeded, want: http.StatusServiceUnavailable},
		"invariant":   {err: ErrFencedMutationInvariantV3, want: http.StatusInternalServerError},
		"opaque":      {err: errors.New("opaque executor failure"), want: http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			executor := &fakeFencedMutationExecutorV3{err: test.err}
			handler, leaf := handlerV3Fixture(t, executor, dataPlanePermissionsV2)
			response := serveCandidateRequestV3(t, handler, leaf, PreparePathV3, envelopeRaw)
			if response.Code != test.want || response.Body.Len() != 0 {
				t.Fatalf("status=%d want=%d body=%q", response.Code, test.want, response.Body.Bytes())
			}
		})
	}

	executor := &fakeFencedMutationExecutorV3{}
	backend := &fakeBackendV2{
		principal:      testPrincipalID,
		resolveOutcome: backendOutcomeV2{kind: finalityanchorexactledgerv2.OutcomeNotFoundV2},
	}
	handler, leaf := handlerV3ForBackend(t, backend, executor, dataPlanePermissionsV2)
	response := serveCandidateRequestV3(t, handler, leaf, ResolvePathV2, mustQueryV2(t, requestRaw))
	if response.Code != http.StatusNotFound {
		t.Fatalf("resolve status=%d", response.Code)
	}
	executeCalls, resolveCalls := backend.callCountsV2()
	if executeCalls != 0 || resolveCalls != 1 {
		t.Fatalf("backend execute=%d resolve=%d", executeCalls, resolveCalls)
	}
}

func handlerV3Fixture(
	t *testing.T,
	executor FencedMutationExecutorV3,
	permissions PermissionV2,
) (*HandlerV3, *x509.Certificate) {
	t.Helper()
	backend := &fakeBackendV2{principal: testPrincipalID}
	return handlerV3ForBackend(t, backend, executor, permissions)
}

func handlerV3ForBackend(
	t *testing.T,
	backend backendV2,
	executor FencedMutationExecutorV3,
	permissions PermissionV2,
) (*HandlerV3, *x509.Certificate) {
	t.Helper()
	base, leaf := handlerForBackendV2(t, backend, permissions)
	handler, err := NewHandlerV3(base.registry, executor, base.config)
	if err != nil {
		t.Fatal(err)
	}
	return handler, leaf
}

func serveCandidateRequestV3(
	t *testing.T,
	handler *HandlerV3,
	leaf *x509.Certificate,
	path string,
	body []byte,
) *httptest.ResponseRecorder {
	t.Helper()
	request := candidateRequestV2(t, leaf, path, body)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}
