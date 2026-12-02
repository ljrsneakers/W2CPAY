package finalityanchorwitnesshttpv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorsignedresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

const (
	testAuthority   = "witness.example:8443"
	testServerName  = "witness.example"
	testPrincipalID = "principal.http.candidate"
	testNamespace   = "floor.http.candidate"
	testTransition  = "commit-bundle"
)

var testZeroDigestV2 = string(bytes.Repeat([]byte{'0'}, sha256.Size*2))

type fakeBackendV2 struct {
	mu             sync.Mutex
	principal      string
	executeOutcome backendOutcomeV2
	resolveOutcome backendOutcomeV2
	executeErr     error
	resolveErr     error
	executeCalls   int
	resolveCalls   int
	lastOperation  string
	lastRaw        []byte
}

type blockingBackendV2 struct {
	principal string
	entered   chan struct{}
	release   chan struct{}
	once      sync.Once
	calls     atomic.Int64
	canceled  atomic.Bool
}

func (backend *blockingBackendV2) principalIDV2() string { return backend.principal }

func (backend *blockingBackendV2) executeV2(
	ctx context.Context,
	_ string,
	_ []byte,
) (backendOutcomeV2, error) {
	backend.calls.Add(1)
	backend.once.Do(func() { close(backend.entered) })
	select {
	case <-ctx.Done():
		backend.canceled.Store(true)
		return backendOutcomeV2{}, ctx.Err()
	case <-backend.release:
		return backendOutcomeV2{kind: finalityanchorexactledgerv2.OutcomeUnavailableV2}, nil
	}
}

func (backend *blockingBackendV2) resolveV2(context.Context, []byte) (backendOutcomeV2, error) {
	return backendOutcomeV2{}, ErrInvariantV2
}

func (backend *fakeBackendV2) principalIDV2() string { return backend.principal }

func (backend *fakeBackendV2) executeV2(
	_ context.Context,
	operation string,
	raw []byte,
) (backendOutcomeV2, error) {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.executeCalls++
	backend.lastOperation = operation
	backend.lastRaw = append([]byte(nil), raw...)
	return cloneBackendOutcomeV2(backend.executeOutcome), backend.executeErr
}

func (backend *fakeBackendV2) resolveV2(
	_ context.Context,
	raw []byte,
) (backendOutcomeV2, error) {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	backend.resolveCalls++
	backend.lastRaw = append([]byte(nil), raw...)
	return cloneBackendOutcomeV2(backend.resolveOutcome), backend.resolveErr
}

func (backend *fakeBackendV2) callCountsV2() (int, int) {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	return backend.executeCalls, backend.resolveCalls
}

func cloneBackendOutcomeV2(value backendOutcomeV2) backendOutcomeV2 {
	value.recordRaw = append([]byte(nil), value.recordRaw...)
	return value
}

func TestHandlerExactRecordFirstReplayAndResolveV2(t *testing.T) {
	backend, requestRaw, queryRaw, factoryCalls, _, _ := realEngineBackendFixtureV2(t)
	handler, leaf := handlerForBackendV2(t, backend, dataPlanePermissionsV2)

	first := serveCandidateRequestV2(t, handler, leaf, PreparePathV2, requestRaw, nil)
	second := serveCandidateRequestV2(t, handler, leaf, PreparePathV2, requestRaw, nil)
	resolved := serveCandidateRequestV2(t, handler, leaf, ResolvePathV2, queryRaw, nil)
	for name, response := range map[string]*httptest.ResponseRecorder{
		"first": first, "replay": second, "resolve": resolved,
	} {
		if response.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%q", name, response.Code, response.Body.Bytes())
		}
		if response.Header().Get("Content-Type") != "application/json" ||
			response.Header().Get("Connection") != "close" ||
			response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s headers=%v", name, response.Header())
		}
	}
	if !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) || !bytes.Equal(first.Body.Bytes(), resolved.Body.Bytes()) {
		t.Fatal("first, replay, and Resolve did not return the byte-identical canonical Record")
	}
	if factoryCalls.Load() != 1 {
		t.Fatalf("Factory calls=%d want=1", factoryCalls.Load())
	}
	record, err := finalityanchorexactledgerv2.ParseCanonicalRecordV2(first.Body.Bytes())
	if err != nil {
		t.Fatalf("parse returned Record: %v", err)
	}
	responseRaw, responseErr := record.ResponseCopyV2()
	receiptRaw, receiptErr := record.SignedReceiptCopyV2()
	if responseErr != nil || receiptErr != nil || len(responseRaw) == 0 || len(receiptRaw) == 0 {
		t.Fatalf("Record exact bytes unavailable: response=%d/%v receipt=%d/%v", len(responseRaw), responseErr, len(receiptRaw), receiptErr)
	}
}

func TestResolveRechecksChangedProtectedPolicyV2(t *testing.T) {
	backend, requestRaw, queryRaw, factoryCalls, store, policyFields := realEngineBackendFixtureV2(t)
	handler, leaf := handlerForBackendV2(t, backend, PermitPrepareV2|PermitResolveV2)

	committed := serveCandidateRequestV2(t, handler, leaf, PreparePathV2, requestRaw, nil)
	if committed.Code != http.StatusOK || committed.Body.Len() == 0 {
		t.Fatalf("commit status=%d body=%q", committed.Code, committed.Body.Bytes())
	}
	committedRaw := append([]byte(nil), committed.Body.Bytes()...)
	beforeResolveTransactions := store.transactions.Load()

	policyFields.AuthorizedPrincipalBindingSHA256 = digestV2([]byte("revoked-http-principal-binding"))
	changedPolicy, err := finalityanchorexactledgerv2.NewProtectedVerificationV2(policyFields)
	if err != nil {
		t.Fatal(err)
	}
	store.replacePolicyV2(changedPolicy)

	resolved := serveCandidateRequestV2(t, handler, leaf, ResolvePathV2, queryRaw, nil)
	if resolved.Code != http.StatusForbidden || resolved.Body.Len() != 0 ||
		resolved.Header().Get("Content-Length") != "0" || bytes.Equal(resolved.Body.Bytes(), committedRaw) {
		t.Fatalf("Resolve after policy change status=%d body=%q headers=%v", resolved.Code, resolved.Body.Bytes(), resolved.Header())
	}
	if store.transactions.Load() != beforeResolveTransactions+1 {
		t.Fatalf("Resolve did not enter current-policy Engine transaction: before=%d after=%d",
			beforeResolveTransactions, store.transactions.Load())
	}
	if factoryCalls.Load() != 1 {
		t.Fatalf("policy-rejected Resolve called Factory: calls=%d", factoryCalls.Load())
	}
}

func TestHandlerOutcomeStatusAndNoOrphanLeakV2(t *testing.T) {
	requestRaw := canonicalPrepareRequestV2(t, "idem.http.outcomes")
	queryRaw, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("signed-factory-material-must-not-escape")
	tests := []struct {
		name       string
		path       string
		body       []byte
		outcome    finalityanchorexactledgerv2.OutcomeKindV2
		backendErr error
		want       int
	}{
		{name: "mutation conflict", path: PreparePathV2, body: requestRaw, outcome: finalityanchorexactledgerv2.OutcomeConflictV2, want: http.StatusConflict},
		{name: "mutation gone", path: PreparePathV2, body: requestRaw, outcome: finalityanchorexactledgerv2.OutcomeGoneV2, want: http.StatusGone},
		{name: "mutation unavailable", path: PreparePathV2, body: requestRaw, outcome: finalityanchorexactledgerv2.OutcomeUnavailableV2, want: http.StatusServiceUnavailable},
		{name: "mutation impossible not found", path: PreparePathV2, body: requestRaw, outcome: finalityanchorexactledgerv2.OutcomeNotFoundV2, want: http.StatusInternalServerError},
		{name: "resolve not found", path: ResolvePathV2, body: queryRaw, outcome: finalityanchorexactledgerv2.OutcomeNotFoundV2, want: http.StatusNotFound},
		{name: "resolve conflict", path: ResolvePathV2, body: queryRaw, outcome: finalityanchorexactledgerv2.OutcomeConflictV2, want: http.StatusConflict},
		{name: "resolve unavailable", path: ResolvePathV2, body: queryRaw, outcome: finalityanchorexactledgerv2.OutcomeUnavailableV2, want: http.StatusServiceUnavailable},
		{name: "resolve impossible applied", path: ResolvePathV2, body: queryRaw, outcome: finalityanchorexactledgerv2.OutcomeAppliedV2, want: http.StatusInternalServerError},
		{name: "backend error", path: PreparePathV2, body: requestRaw, backendErr: errors.New("factory leaked material"), want: http.StatusInternalServerError},
		{name: "backend timeout", path: PreparePathV2, body: requestRaw, backendErr: context.DeadlineExceeded, want: http.StatusServiceUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeBackendV2{principal: testPrincipalID, executeErr: test.backendErr, resolveErr: test.backendErr}
			value := backendOutcomeV2{kind: test.outcome, recordRaw: secret}
			fake.executeOutcome = value
			fake.resolveOutcome = value
			handler, leaf := handlerForBackendV2(t, fake, dataPlanePermissionsV2)
			response := serveCandidateRequestV2(t, handler, leaf, test.path, test.body, nil)
			if response.Code != test.want || response.Body.Len() != 0 || response.Header().Get("Content-Length") != "0" {
				t.Fatalf("status=%d body=%q headers=%v", response.Code, response.Body.Bytes(), response.Header())
			}
			if bytes.Contains(response.Body.Bytes(), secret) {
				t.Fatal("non-success response leaked Factory material")
			}
		})
	}
}

func TestMutationUsesServerOwnedBoundedContextV2(t *testing.T) {
	backend := &blockingBackendV2{
		principal: testPrincipalID, entered: make(chan struct{}), release: make(chan struct{}),
	}
	handler, leaf := handlerForBackendV2(t, backend, PermitPrepareV2)
	requestRaw := canonicalPrepareRequestV2(t, "idem.http.server-context")
	request := candidateRequestV2(t, leaf, PreparePathV2, requestRaw)
	requestContext, cancelRequest := context.WithCancel(request.Context())
	request = request.WithContext(requestContext)
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handler.ServeHTTP(response, request)
		close(done)
	}()
	select {
	case <-backend.entered:
	case <-time.After(time.Second):
		t.Fatal("backend did not start")
	}
	cancelRequest()
	select {
	case <-done:
		t.Fatal("request cancellation stopped the accepted mutation")
	case <-time.After(25 * time.Millisecond):
	}
	close(backend.release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("released mutation did not return")
	}
	if backend.calls.Load() != 1 || backend.canceled.Load() ||
		response.Code != http.StatusServiceUnavailable || response.Body.Len() != 0 {
		t.Fatalf("calls=%d canceled=%v status=%d body=%q", backend.calls.Load(), backend.canceled.Load(), response.Code, response.Body.Bytes())
	}
}

func TestUnavailableThenIndependentResolveReturnsCommittedRecordV2(t *testing.T) {
	realBackend, requestRaw, queryRaw, factoryCalls, _, _ := realEngineBackendFixtureV2(t)
	committed, err := realBackend.executeV2(
		context.Background(), finalityanchorexactresultv2.OperationPrepare, requestRaw,
	)
	if err != nil || committed.kind != finalityanchorexactledgerv2.OutcomeAppliedV2 {
		t.Fatalf("seed committed Record: kind=%s err=%v", committed.kind, err)
	}
	resolved := cloneBackendOutcomeV2(committed)
	resolved.kind = finalityanchorexactledgerv2.OutcomeReplayV2
	fake := &fakeBackendV2{
		principal: testPrincipalID,
		executeOutcome: backendOutcomeV2{
			kind:      finalityanchorexactledgerv2.OutcomeUnavailableV2,
			recordRaw: []byte("uncommitted-factory-material"),
		},
		resolveOutcome: resolved,
	}
	handler, leaf := handlerForBackendV2(t, fake, PermitPrepareV2|PermitResolveV2)
	mutation := serveCandidateRequestV2(t, handler, leaf, PreparePathV2, requestRaw, nil)
	if mutation.Code != http.StatusServiceUnavailable || mutation.Body.Len() != 0 {
		t.Fatalf("mutation status=%d body=%q", mutation.Code, mutation.Body.Bytes())
	}
	resolve := serveCandidateRequestV2(t, handler, leaf, ResolvePathV2, queryRaw, nil)
	if resolve.Code != http.StatusOK || !bytes.Equal(resolve.Body.Bytes(), committed.recordRaw) {
		t.Fatalf("Resolve status=%d exact=%v", resolve.Code, bytes.Equal(resolve.Body.Bytes(), committed.recordRaw))
	}
	executeCalls, resolveCalls := fake.callCountsV2()
	if executeCalls != 1 || resolveCalls != 1 || factoryCalls.Load() != 1 {
		t.Fatalf("calls execute=%d resolve=%d Factory=%d", executeCalls, resolveCalls, factoryCalls.Load())
	}
}

func TestHandlerStrictHTTPAndPermissionMatrixV2(t *testing.T) {
	requestRaw := canonicalPrepareRequestV2(t, "idem.http.strict")
	fake := &fakeBackendV2{
		principal:      testPrincipalID,
		executeOutcome: backendOutcomeV2{kind: finalityanchorexactledgerv2.OutcomeUnavailableV2},
	}
	handler, leaf := handlerForBackendV2(t, fake, dataPlanePermissionsV2)
	tests := []struct {
		name   string
		mutate func(*http.Request)
		path   string
		body   []byte
		want   int
	}{
		{name: "valid reaches backend", want: http.StatusServiceUnavailable},
		{name: "wrong host", mutate: func(r *http.Request) { r.Host = "other.example:8443" }, want: http.StatusMisdirectedRequest},
		{name: "no TLS", mutate: func(r *http.Request) { r.TLS = nil }, want: http.StatusForbidden},
		{name: "wrong SNI", mutate: func(r *http.Request) { r.TLS.ServerName = "other.example" }, want: http.StatusForbidden},
		{name: "wrong ALPN", mutate: func(r *http.Request) { r.TLS.NegotiatedProtocol = "h2" }, want: http.StatusForbidden},
		{name: "HTTP2", mutate: func(r *http.Request) { r.ProtoMajor, r.ProtoMinor = 2, 0 }, want: http.StatusForbidden},
		{name: "query", mutate: func(r *http.Request) { r.URL.RawQuery = "principal=x" }, want: http.StatusBadRequest},
		{name: "raw path", mutate: func(r *http.Request) { r.URL.RawPath = "/v2%2fprepare" }, want: http.StatusBadRequest},
		{name: "forwarded client cert", mutate: func(r *http.Request) { r.Header.Set("X-Forwarded-Client-Cert", "spoof") }, want: http.StatusBadRequest},
		{name: "principal header", mutate: func(r *http.Request) { r.Header.Set("X-Principal-ID", "other") }, want: http.StatusBadRequest},
		{name: "not found path", path: "/v2/prepare/", want: http.StatusNotFound},
		{name: "wrong method", mutate: func(r *http.Request) { r.Method = http.MethodPut }, want: http.StatusMethodNotAllowed},
		{name: "chunked", mutate: func(r *http.Request) { r.TransferEncoding = []string{"chunked"}; r.ContentLength = -1 }, want: http.StatusBadRequest},
		{name: "missing length", mutate: func(r *http.Request) { r.ContentLength = 0 }, want: http.StatusBadRequest},
		{name: "too large", mutate: func(r *http.Request) { r.ContentLength = MaximumBodyV2 + 1 }, want: http.StatusRequestEntityTooLarge},
		{name: "content encoding", mutate: func(r *http.Request) { r.Header.Set("Content-Encoding", "identity") }, want: http.StatusBadRequest},
		{name: "duplicate content type", mutate: func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }, want: http.StatusBadRequest},
		{name: "content type parameter", mutate: func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") }, want: http.StatusUnsupportedMediaType},
		{name: "upgrade", mutate: func(r *http.Request) { r.Header.Set("Upgrade", "h2c") }, want: http.StatusBadRequest},
		{name: "connection", mutate: func(r *http.Request) { r.Header.Set("Connection", "keep-alive") }, want: http.StatusBadRequest},
		{name: "truncated", mutate: func(r *http.Request) { r.ContentLength++ }, want: http.StatusBadRequest},
		{name: "noncanonical", body: []byte("{}"), want: http.StatusBadRequest},
		{name: "operation path mismatch", path: FinalizePathV2, want: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			beforeExecute, beforeResolve := fake.callCountsV2()
			path := test.path
			if path == "" {
				path = PreparePathV2
			}
			body := test.body
			if body == nil {
				body = requestRaw
			}
			request := candidateRequestV2(t, leaf, path, body)
			if test.mutate != nil {
				test.mutate(request)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.want || (response.Code != http.StatusOK && response.Body.Len() != 0) {
				t.Fatalf("status=%d want=%d body=%q", response.Code, test.want, response.Body.Bytes())
			}
			afterExecute, afterResolve := fake.callCountsV2()
			if test.name == "valid reaches backend" {
				if afterExecute != beforeExecute+1 || afterResolve != beforeResolve {
					t.Fatalf("valid request call delta execute=%d resolve=%d", afterExecute-beforeExecute, afterResolve-beforeResolve)
				}
			} else if afterExecute != beforeExecute || afterResolve != beforeResolve {
				t.Fatalf("rejected request reached backend: execute=%d resolve=%d", afterExecute-beforeExecute, afterResolve-beforeResolve)
			}
		})
	}
	restricted, restrictedLeaf := handlerForBackendV2(t, fake, PermitPrepareV2)
	permissionResponse := serveCandidateRequestV2(
		t, restricted, restrictedLeaf, ResolvePathV2, mustQueryV2(t, requestRaw), nil,
	)
	if permissionResponse.Code != http.StatusForbidden || permissionResponse.Body.Len() != 0 {
		t.Fatalf("Resolve permission status=%d body=%q", permissionResponse.Code, permissionResponse.Body.Bytes())
	}
}

func TestHandlerRejectsPersistedRecordBindingDriftV2(t *testing.T) {
	backend, requestRaw, _, _, _, _ := realEngineBackendFixtureV2(t)
	outcome, err := backend.executeV2(context.Background(), finalityanchorexactresultv2.OperationPrepare, requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func(*backendOutcomeV2)
	}{
		{name: "principal", mutate: func(v *backendOutcomeV2) { v.principalID = "principal.other" }},
		{name: "key", mutate: func(v *backendOutcomeV2) { v.idempotencyKey = "idem.other" }},
		{name: "operation", mutate: func(v *backendOutcomeV2) { v.operation = finalityanchorexactresultv2.OperationFinalize }},
		{name: "digest", mutate: func(v *backendOutcomeV2) { v.requestDigest = digestV2([]byte("other")) }},
		{name: "raw", mutate: func(v *backendOutcomeV2) { v.recordRaw = []byte("{}") }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := cloneBackendOutcomeV2(outcome)
			test.mutate(&value)
			fake := &fakeBackendV2{principal: testPrincipalID, executeOutcome: value}
			handler, leaf := handlerForBackendV2(t, fake, PermitPrepareV2)
			response := serveCandidateRequestV2(t, handler, leaf, PreparePathV2, requestRaw, nil)
			if response.Code != http.StatusInternalServerError || response.Body.Len() != 0 {
				t.Fatalf("status=%d body=%q", response.Code, response.Body.Bytes())
			}
		})
	}
}

func handlerForBackendV2(
	t *testing.T,
	backend backendV2,
	permissions PermissionV2,
) (*HandlerV2, *x509.Certificate) {
	t.Helper()
	service, err := newPrincipalServiceV2(backend)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("candidate-client-spki")}
	pin := digestV2(leaf.RawSubjectPublicKeyInfo)
	registry, err := NewPeerRegistryV2([]PeerBindingV2{{
		ClientLeafSPKISHA256: pin, Permissions: permissions, Service: service,
	}})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandlerV2(registry, DefaultHandlerConfigV2(testAuthority, testServerName))
	if err != nil {
		t.Fatal(err)
	}
	return handler, leaf
}

func candidateRequestV2(
	t *testing.T,
	leaf *x509.Certificate,
	path string,
	body []byte,
) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	request.Host = testAuthority
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{
		Version: tls.VersionTLS13, HandshakeComplete: true,
		ServerName: testServerName, NegotiatedProtocol: "http/1.1",
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}
	return request
}

func serveCandidateRequestV2(
	t *testing.T,
	handler *HandlerV2,
	leaf *x509.Certificate,
	path string,
	body []byte,
	mutate func(*http.Request),
) *httptest.ResponseRecorder {
	t.Helper()
	request := candidateRequestV2(t, leaf, path, body)
	if mutate != nil {
		mutate(request)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func canonicalPrepareRequestV2(t *testing.T, idempotencyKey string) []byte {
	t.Helper()
	evidence, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch: 8, CurrentFloorSHA256: digestV2([]byte("floor-current")),
			NextEpoch: 9, NextFloorSHA256: digestV2([]byte("floor-next")),
			HandoffReceiptSHA256: digestV2([]byte("handoff")),
			PendingStateSHA256:   digestV2([]byte("pending")), TransitionOperation: testTransition,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := finalityanchorexactresultv2.CanonicalRequestV2(finalityanchorexactresultv2.RequestV2{
		Schema:    finalityanchorexactresultv2.RequestSchemaV2,
		RequestID: "request.http.prepare", IdempotencyKey: idempotencyKey,
		Operation:      finalityanchorexactresultv2.OperationPrepare,
		StateNamespace: testNamespace, PrincipalBindingSHA256: digestV2([]byte("opaque-principal-binding")),
		ExpectedStateSequence: 1, ExpectedCheckpointSHA256: digestV2([]byte("checkpoint")),
		ExpectedPendingPrepareSHA256: testZeroDigestV2,
		EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256:               digestV2(evidence), Evidence: evidence,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustQueryV2(t *testing.T, requestRaw []byte) []byte {
	t.Helper()
	raw, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func digestV2(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type memoryStoreV2 struct {
	mu           sync.Mutex
	transactions atomic.Int64
	state        finalityanchorexactledgerv2.StateV2
	policy       finalityanchorexactledgerv2.ProtectedVerificationV2
	records      map[string]finalityanchorexactledgerv2.RecordV2
	now          time.Time
}

func (store *memoryStoreV2) replacePolicyV2(policy finalityanchorexactledgerv2.ProtectedVerificationV2) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.policy = policy
}

func (store *memoryStoreV2) WithLinearizableKeyTransaction(
	_ context.Context,
	_ finalityanchorexactledgerv2.KeyV2,
	fn func(finalityanchorexactledgerv2.TransactionV2) error,
) error {
	store.transactions.Add(1)
	store.mu.Lock()
	defer store.mu.Unlock()
	records := make(map[string]finalityanchorexactledgerv2.RecordV2, len(store.records))
	for key, record := range store.records {
		records[key] = record
	}
	tx := &memoryTransactionV2{state: store.state, policy: store.policy, records: records, now: store.now}
	if err := fn(tx); err != nil {
		return err
	}
	store.state = tx.state
	store.records = tx.records
	return nil
}

type memoryTransactionV2 struct {
	state    finalityanchorexactledgerv2.StateV2
	policy   finalityanchorexactledgerv2.ProtectedVerificationV2
	records  map[string]finalityanchorexactledgerv2.RecordV2
	now      time.Time
	reserved string
}

func (tx *memoryTransactionV2) LoadProtectedVerificationForShare(
	_ context.Context,
	_ finalityanchorexactledgerv2.AuthenticatedCallV2,
) (finalityanchorexactledgerv2.ProtectedVerificationV2, error) {
	return tx.policy, nil
}

func (tx *memoryTransactionV2) ProtectedNow(context.Context) (time.Time, error) {
	return tx.now, nil
}

func (tx *memoryTransactionV2) LookupSlot(
	_ context.Context,
	key finalityanchorexactledgerv2.KeyV2,
) (finalityanchorexactledgerv2.SlotV2, error) {
	value := memoryKeyV2(key)
	record, ok := tx.records[value]
	if !ok {
		return finalityanchorexactledgerv2.MissingSlotV2(), nil
	}
	return finalityanchorexactledgerv2.RecordSlotV2(record)
}

func (tx *memoryTransactionV2) ReserveMissingKey(
	_ context.Context,
	key finalityanchorexactledgerv2.KeyV2,
) error {
	value := memoryKeyV2(key)
	if _, exists := tx.records[value]; exists || tx.reserved != "" {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	tx.reserved = value
	return nil
}

func (tx *memoryTransactionV2) LoadStateForUpdate(
	_ context.Context,
	_ string,
) (finalityanchorexactledgerv2.StateV2, error) {
	return tx.state, nil
}

func (tx *memoryTransactionV2) AssertStateVersionAncestor(
	context.Context,
	finalityanchorexactledgerv2.StateV2,
	finalityanchorexactledgerv2.StateV2,
) error {
	return finalityanchorexactledgerv2.ErrStoreInvariant
}

func (tx *memoryTransactionV2) Publish(
	_ context.Context,
	_ finalityanchorexactledgerv2.StateV2,
	after finalityanchorexactledgerv2.StateV2,
	record finalityanchorexactledgerv2.RecordV2,
	_ finalityanchorexactledgerv2.TransitionV2,
) error {
	if tx.reserved == "" {
		return finalityanchorexactledgerv2.ErrStoreInvariant
	}
	tx.state = after
	tx.records[tx.reserved] = record
	return nil
}

func memoryKeyV2(key finalityanchorexactledgerv2.KeyV2) string {
	fields, _ := key.FieldsV2()
	return fields.PrincipalID + "\x00" + fields.IdempotencyKey
}

func realEngineBackendFixtureV2(
	t *testing.T,
) (
	*EngineBackendV2,
	[]byte,
	[]byte,
	*atomic.Int64,
	*memoryStoreV2,
	finalityanchorexactledgerv2.ProtectedVerificationFieldsV2,
) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	chain, err := finalityv5fixture.BuildExactResultAnchorChain(now, 8, 7)
	if err != nil {
		t.Fatal(err)
	}
	principalBinding := digestV2([]byte("opaque-http-principal-binding"))
	pendingState := digestV2([]byte("http-pending-state"))
	currentDigest := digestV2(chain.CurrentCheckpointRaw)
	prepareDigest := digestV2(chain.PrepareRaw)
	evidence, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(
		finalityanchorexactresultv2.PrepareEvidenceV2{
			Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
			CurrentEpoch: chain.Prepare.CurrentEpoch, CurrentFloorSHA256: chain.Prepare.CurrentFloorSHA256,
			NextEpoch: chain.Prepare.NextEpoch, NextFloorSHA256: chain.Prepare.NextFloorSHA256,
			HandoffReceiptSHA256: chain.Prepare.HandoffReceiptSHA256,
			PendingStateSHA256:   pendingState, TransitionOperation: testTransition,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	request := finalityanchorexactresultv2.RequestV2{
		Schema:    finalityanchorexactresultv2.RequestSchemaV2,
		RequestID: "request.http.real.prepare", IdempotencyKey: "idem.http.real.prepare",
		Operation:      finalityanchorexactresultv2.OperationPrepare,
		StateNamespace: testNamespace, PrincipalBindingSHA256: principalBinding,
		ExpectedStateSequence: 1, ExpectedCheckpointSHA256: currentDigest,
		ExpectedPendingPrepareSHA256: testZeroDigestV2,
		EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256:               digestV2(evidence), Evidence: evidence,
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(request)
	if err != nil {
		t.Fatal(err)
	}
	requestDigest, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	response := finalityanchorexactresultv2.ResponseV2{
		Schema:    finalityanchorexactresultv2.ResponseSchemaV2,
		RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
		Operation: request.Operation, MutationRequestSHA256: requestDigest,
		Status:       finalityanchorexactresultv2.StatusOK,
		ArtifactType: finalityflooranchor.PrepareSchemaV1, ArtifactSHA256: prepareDigest,
		ArtifactBase64:       base64.RawURLEncoding.EncodeToString(chain.PrepareRaw),
		WitnessStateSequence: 2, CurrentCheckpointSHA256: currentDigest,
		PendingPrepareSHA256: prepareDigest,
	}
	responseRaw, err := finalityanchorexactresultv2.CanonicalResponseV2(response)
	if err != nil {
		t.Fatal(err)
	}
	receipt := finalityanchorsignedresultv2.SignedResultReceiptV2{
		Schema:                    finalityanchorsignedresultv2.ReceiptSchemaV2,
		VerificationPolicyVersion: finalityanchorsignedresultv2.VerificationPolicyVersionV2,
		WitnessSetID:              chain.Trust.WitnessSetID, AnchorTrustStoreSHA256: chain.TrustPin,
		AnchorTrustSequence: chain.Trust.Sequence, StateNamespace: testNamespace,
		PrincipalBindingSHA256: principalBinding, AuthorizationGeneration: 3,
		RequestID: request.RequestID, IdempotencyKey: request.IdempotencyKey,
		MutationOperation: request.Operation, TransitionOperation: testTransition,
		MutationRequestSHA256: requestDigest, RequestEvidenceSchema: request.EvidenceSchema,
		RequestEvidenceSHA256: request.EvidenceSHA256, ArtifactType: response.ArtifactType,
		ArtifactSHA256:      response.ArtifactSHA256,
		BeforeStateSequence: 1, AfterStateSequence: 2,
		BeforeCurrentCheckpointSHA256: currentDigest,
		BeforePendingPrepareSHA256:    testZeroDigestV2, BeforePendingStateSHA256: testZeroDigestV2,
		AfterCurrentCheckpointSHA256: currentDigest, AfterPendingPrepareSHA256: prepareDigest,
		AfterPendingStateSHA256: pendingState, AfterPendingTransitionOperation: testTransition,
	}
	state, err := finalityanchorexactledgerv2.NewStateV2(finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: testNamespace, Sequence: 1, CurrentCheckpointSHA256: currentDigest,
		PendingPrepareSHA256: testZeroDigestV2, PendingStateSHA256: testZeroDigestV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	policyFields := finalityanchorexactledgerv2.ProtectedVerificationFieldsV2{
		PrincipalID: testPrincipalID, AuthorizedStateNamespace: testNamespace,
		AuthorizedPrincipalBindingSHA256: principalBinding, CurrentAuthorizationGeneration: 3,
		MinimumAnchorTrustSequence: chain.Trust.Sequence, MinimumStateSequence: 1,
		TrustRaw: chain.TrustRaw, TrustPin: chain.TrustPin,
	}
	policy, err := finalityanchorexactledgerv2.NewProtectedVerificationV2(policyFields)
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStoreV2{state: state, policy: policy, records: map[string]finalityanchorexactledgerv2.RecordV2{}, now: now}
	mutator, err := finalityanchorexactledgerv2.NewEngineV2(store)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := finalityanchorexactledgerv2.NewEngineV2(store)
	if err != nil {
		t.Fatal(err)
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: testPrincipalID},
	)
	if err != nil {
		t.Fatal(err)
	}
	var factoryCalls atomic.Int64
	factory := func(
		_ context.Context,
		_ finalityanchorexactledgerv2.StateV2,
		factoryRequest []byte,
		signing finalityanchorexactledgerv2.SigningContextV2,
	) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
		factoryCalls.Add(1)
		if !bytes.Equal(factoryRequest, requestRaw) {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("Factory request drifted")
		}
		startedAt, err := signing.StartedAtV2()
		if err != nil {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, err
		}
		value := receipt
		value.CompletedAt = startedAt.UTC().Format("2006-01-02T15:04:05.000000Z")
		receiptRaw, err := chain.SignExactResultReceipt(value)
		if err != nil {
			return finalityanchorexactledgerv2.ResultMaterialV2{}, err
		}
		return finalityanchorexactledgerv2.NewResultMaterialV2(
			finalityanchorexactledgerv2.ResultMaterialFieldsV2{
				CanonicalRequestRaw: requestRaw, CanonicalResponseRaw: responseRaw,
				SignedReceiptRaw: receiptRaw, ArtifactRaw: chain.PrepareRaw,
				BeforeCheckpointRaw: chain.CurrentCheckpointRaw,
			},
		)
	}
	backend, err := NewEngineBackendV2(call, mutator, resolver, factory, factory)
	if err != nil {
		t.Fatal(err)
	}
	queryRaw, err := finalityanchorexactresultv2.BuildResultQueryFromCanonicalRequest(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	return backend, requestRaw, queryRaw, &factoryCalls, store, policyFields
}
