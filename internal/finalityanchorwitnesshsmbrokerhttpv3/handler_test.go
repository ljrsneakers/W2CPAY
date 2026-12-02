package finalityanchorwitnesshsmbrokerhttpv3

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	exact "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	broker "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshsmbrokerv3"
	intent "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

type peerFixtureV3 struct {
	peer PeerV3
	err  error
}

func (fixture peerFixtureV3) CurrentPeerV3(*http.Request) (PeerV3, error) {
	return fixture.peer, fixture.err
}

type submitterFixtureV3 struct {
	status broker.StatusV3
	err    error
	calls  int
	view   intent.IntentSpecViewV2
}

func (fixture *submitterFixtureV3) SubmitStatusV3(_ *http.Request, spec intent.IntentSpecV2) (broker.StatusV3, error) {
	fixture.calls++
	fixture.view, _ = spec.FieldsV2()
	return fixture.status, fixture.err
}

func digestV3(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func validBodyV3(t *testing.T) ([]byte, []byte) {
	t.Helper()
	evidence, err := exact.CanonicalPrepareEvidenceV2(exact.PrepareEvidenceV2{
		Schema: exact.PrepareEvidenceSchemaV2, CurrentEpoch: 7,
		CurrentFloorSHA256: digestV3([]byte("current")), NextEpoch: 8,
		NextFloorSHA256: digestV3([]byte("next")), HandoffReceiptSHA256: digestV3([]byte("handoff")),
		PendingStateSHA256: digestV3([]byte("pending")), TransitionOperation: "commit-bundle",
	})
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, err := exact.CanonicalRequestV2(exact.RequestV2{
		Schema: exact.RequestSchemaV2, RequestID: "request.candidate", IdempotencyKey: "idem.candidate",
		Operation: exact.OperationPrepare, StateNamespace: "namespace.candidate",
		PrincipalBindingSHA256: digestV3([]byte("binding")), ExpectedStateSequence: 11,
		ExpectedCheckpointSHA256:     digestV3([]byte("checkpoint")),
		ExpectedPendingPrepareSHA256: strings.Repeat("0", 64), EvidenceSchema: exact.PrepareEvidenceSchemaV2,
		EvidenceSHA256: digestV3(evidence), Evidence: evidence,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"intent_id":"intent.candidate","effect_id":"` + digestV3([]byte("effect")) +
		`","principal_id":"principal.candidate","canonical_request_base64":"` +
		base64.RawURLEncoding.EncodeToString(requestRaw) + `"}`)
	return body, requestRaw
}

func requestV3(t *testing.T, body []byte) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, SubmitPathV3, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	return request
}

func TestExactAuthenticatedSubmitReturnsStatusOnlyV3(t *testing.T) {
	body, requestRaw := validBodyV3(t)
	for _, test := range []struct {
		status broker.StatusV3
		code   int
	}{
		{status: broker.StatusDispatchedV3, code: http.StatusOK},
		{status: broker.StatusResolveOnlyV3, code: http.StatusAccepted},
		{status: broker.StatusUnknownV3, code: http.StatusAccepted},
		{status: broker.StatusUnavailableV3, code: http.StatusServiceUnavailable},
		{status: broker.StatusConflictManualV3, code: http.StatusConflict},
	} {
		t.Run(string(test.status), func(t *testing.T) {
			submitter := &submitterFixtureV3{status: test.status}
			handler, err := newHandlerV3(submitter, peerFixtureV3{peer: PeerV3{PeerID: "worker.candidate", AllowedPrincipalID: "principal.candidate"}})
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, requestV3(t, body))
			if response.Code != test.code || submitter.calls != 1 || !bytes.Equal(submitter.view.CanonicalRequestRaw, requestRaw) {
				t.Fatalf("code=%d calls=%d request_equal=%t", response.Code, submitter.calls, bytes.Equal(submitter.view.CanonicalRequestRaw, requestRaw))
			}
			text := response.Body.String()
			if !strings.Contains(text, `"retry_mutation":false`) || strings.Contains(text, "canonical_request") || strings.Contains(text, "permit") || strings.Contains(text, "certificate") {
				t.Fatalf("unsafe response = %s", text)
			}
		})
	}
}

func TestMalformedOrUnauthenticatedRequestsNeverReachBrokerV3(t *testing.T) {
	body, _ := validBodyV3(t)
	tests := []struct {
		name   string
		body   []byte
		mutate func(*http.Request)
		peer   peerFixtureV3
	}{
		{name: "wrong method", body: body, mutate: func(request *http.Request) { request.Method = http.MethodGet }, peer: peerFixtureV3{peer: PeerV3{PeerID: "worker.candidate", AllowedPrincipalID: "principal.candidate"}}},
		{name: "query", body: body, mutate: func(request *http.Request) { request.URL.RawQuery = "x=1"; request.RequestURI += "?x=1" }, peer: peerFixtureV3{peer: PeerV3{PeerID: "worker.candidate", AllowedPrincipalID: "principal.candidate"}}},
		{name: "content type", body: body, mutate: func(request *http.Request) { request.Header.Set("Content-Type", "application/json; charset=utf-8") }, peer: peerFixtureV3{peer: PeerV3{PeerID: "worker.candidate", AllowedPrincipalID: "principal.candidate"}}},
		{name: "transport unauthenticated", body: body, peer: peerFixtureV3{err: errors.New("no peer")}},
		{name: "principal mismatch", body: body, peer: peerFixtureV3{peer: PeerV3{PeerID: "worker.candidate", AllowedPrincipalID: "principal.other"}}},
		{name: "duplicate", body: bytes.Replace(body, []byte(`{"intent_id"`), []byte(`{"intent_id":"intent.other","intent_id"`), 1), peer: peerFixtureV3{peer: PeerV3{PeerID: "worker.candidate", AllowedPrincipalID: "principal.candidate"}}},
		{name: "unknown", body: bytes.Replace(body, []byte(`{"intent_id"`), []byte(`{"extra":"x","intent_id"`), 1), peer: peerFixtureV3{peer: PeerV3{PeerID: "worker.candidate", AllowedPrincipalID: "principal.candidate"}}},
		{name: "null", body: bytes.Replace(body, []byte(`"intent.candidate"`), []byte(`null`), 1), peer: peerFixtureV3{peer: PeerV3{PeerID: "worker.candidate", AllowedPrincipalID: "principal.candidate"}}},
		{name: "trailing", body: append(append([]byte(nil), body...), []byte(` {}`)...), peer: peerFixtureV3{peer: PeerV3{PeerID: "worker.candidate", AllowedPrincipalID: "principal.candidate"}}},
		{name: "bad base64", body: bytes.Replace(body, []byte(`"canonical_request_base64":"`), []byte(`"canonical_request_base64":"!`), 1), peer: peerFixtureV3{peer: PeerV3{PeerID: "worker.candidate", AllowedPrincipalID: "principal.candidate"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			submitter := &submitterFixtureV3{status: broker.StatusDispatchedV3}
			handler, _ := newHandlerV3(submitter, test.peer)
			request := requestV3(t, test.body)
			if test.mutate != nil {
				test.mutate(request)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code < 400 || submitter.calls != 0 {
				t.Fatalf("code=%d calls=%d", response.Code, submitter.calls)
			}
		})
	}
}

func TestConstructionAndBrokerInvariantFailClosedV3(t *testing.T) {
	if _, err := NewV3(nil, nil); !errors.Is(err, ErrHTTPInvariantV3) {
		t.Fatalf("NewV3 error = %v", err)
	}
	if _, err := newHandlerV3(nil, peerFixtureV3{}); !errors.Is(err, ErrHTTPInvariantV3) {
		t.Fatalf("newHandlerV3 error = %v", err)
	}
	body, _ := validBodyV3(t)
	submitter := &submitterFixtureV3{err: errors.New("invalid broker result")}
	handler, _ := newHandlerV3(submitter, peerFixtureV3{peer: PeerV3{PeerID: "worker.candidate", AllowedPrincipalID: "principal.candidate"}})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, requestV3(t, body))
	if response.Code != http.StatusInternalServerError || submitter.calls != 1 {
		t.Fatalf("code=%d calls=%d", response.Code, submitter.calls)
	}
}
