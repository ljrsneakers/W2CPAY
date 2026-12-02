package finalityanchorwitnesscredentialrotationhttpv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	credentialrotationwriterv2 "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationwriterv2"
)

const (
	testOriginV2         = "https://admin.example.com"
	testUserIDV2         = "0195e49a-7000-7a11-8a22-111111111111"
	testSessionIDV2      = "0195e49a-7000-7a11-8a22-222222222222"
	testIdempotencyV2    = "credential-rotation-20260813-0001"
	testCommandIDV2      = "credential.rotate.20260813.0001"
	testCommandSHA256V2  = "1111111111111111111111111111111111111111111111111111111111111111"
	testManifestSHA256V2 = "2222222222222222222222222222222222222222222222222222222222222222"
	testSPKISHA256V2     = "3333333333333333333333333333333333333333333333333333333333333333"
)

type executorStubV2 struct {
	outcome   credentialrotationwriterv2.OutcomeV2
	err       error
	calls     int
	principal auth.AdminRequestPrincipal
	fields    credentialrotationwriterv2.CommandFieldsV2
}

func (stub *executorStubV2) AuthorizeAndExecuteV2(
	_ context.Context,
	principal auth.AdminRequestPrincipal,
	fields credentialrotationwriterv2.CommandFieldsV2,
) (credentialrotationwriterv2.OutcomeV2, error) {
	stub.calls++
	stub.principal = principal
	stub.fields = fields
	return stub.outcome, stub.err
}

type principalStubV2 struct {
	principal auth.AdminRequestPrincipal
	err       error
	calls     int
}

func (stub *principalStubV2) ResolveAdminRequestPrincipal(
	_ *http.Request,
) (auth.AdminRequestPrincipal, error) {
	stub.calls++
	return stub.principal, stub.err
}

type handlerFixtureV2 struct {
	handler    *HandlerV2
	executor   *executorStubV2
	principals *principalStubV2
}

func newHandlerFixtureV2(t *testing.T) handlerFixtureV2 {
	t.Helper()
	browser, err := auth.NewBrowserSecurity(auth.BrowserSecurityOptions{
		RefreshTTL: 8 * time.Hour, AllowedOrigins: []string{testOriginV2},
	})
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := auth.NewAuthorization(
		[]string{credentialrotationwriterv2.PermissionV2},
		[]auth.PermissionGrant{{
			Permission: credentialrotationwriterv2.PermissionV2,
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatal(err)
	}
	executor := &executorStubV2{outcome: credentialrotationwriterv2.OutcomeV2{
		CommandSHA256: testCommandSHA256V2, PrincipalID: "witness-principal-a",
		PolicyRevision: 20, EndpointManifestSHA256: testManifestSHA256V2,
		ClientMappingGeneration: 9, ClientCertificateSPKISHA256: testSPKISHA256V2,
	}}
	principals := &principalStubV2{principal: auth.AdminRequestPrincipal{
		UserID: testUserIDV2, SessionID: testSessionIDV2, Authorization: authorization,
	}}
	handler, err := newHandlerV2(
		executor,
		principals,
		auth.AdminClientIPResolverFunc(func(*http.Request) (netip.Addr, error) {
			return netip.MustParseAddr("203.0.113.40"), nil
		}),
		browser,
		OptionsV2{OperationTimeout: 5 * time.Second, RequestIDEntropy: bytes.NewReader(bytes.Repeat([]byte{0xab}, 64))},
	)
	if err != nil {
		t.Fatal(err)
	}
	return handlerFixtureV2{handler: handler, executor: executor, principals: principals}
}

type requestCarriersV2 struct {
	proof   string
	binding string
}

func validRequestV2(t *testing.T, body string) (*http.Request, requestCarriersV2) {
	t.Helper()
	proof, _, err := auth.GenerateAdminStepUpProofToken()
	if err != nil {
		t.Fatal(err)
	}
	binding, _, err := auth.GenerateAdminStepUpBrowserBindingToken()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := auth.GenerateCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(
		http.MethodPost,
		testOriginV2+credentialrotationwriterv2.RouteV2,
		strings.NewReader(body),
	)
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	request.Header.Set("Origin", testOriginV2)
	request.Header.Set(auth.AdminCSRFHeaderName, csrf)
	request.Header.Set(StepUpProofHeaderName, proof)
	request.Header.Set(IdempotencyHeaderName, testIdempotencyV2)
	request.Header.Set("User-Agent", "W2CPay-Admin/2")
	request.AddCookie(&http.Cookie{Name: auth.AdminCSRFCookieName, Value: csrf})
	request.AddCookie(&http.Cookie{Name: auth.AdminStepUpBindingCookieName, Value: binding})
	return request, requestCarriersV2{proof: proof, binding: binding}
}

func validBodyV2() string {
	return `{"command_id":"` + testCommandIDV2 + `","command_sha256":"` +
		testCommandSHA256V2 + `","reason":"Rotate expiring witness client credential"}`
}

func TestHandlerV2HashesAllCarriersAndReturnsOnlyOutcomeMetadata(t *testing.T) {
	fixture := newHandlerFixtureV2(t)
	body := validBodyV2()
	request, carriers := validRequestV2(t, body)
	recorder := httptest.NewRecorder()

	fixture.handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK || fixture.executor.calls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", recorder.Code, fixture.executor.calls, recorder.Body.String())
	}
	wantProof, _ := auth.HashAdminStepUpProofToken(carriers.proof)
	wantBinding, _ := auth.HashAdminStepUpBrowserBindingToken(carriers.binding)
	if fixture.executor.fields.RawBodySHA256 != sha256.Sum256([]byte(body)) ||
		fixture.executor.fields.StepUpProofSHA256 != wantProof ||
		fixture.executor.fields.StepUpBindingSHA256 != wantBinding ||
		fixture.executor.fields.IdempotencySHA256 != sha256.Sum256([]byte(testIdempotencyV2)) {
		t.Fatalf("carrier hashes drifted: %+v", fixture.executor.fields)
	}
	if fixture.executor.fields.CommandID != testCommandIDV2 ||
		fixture.executor.fields.CommandSHA256 != testCommandSHA256V2 ||
		fixture.executor.fields.Reason != "Rotate expiring witness client credential" ||
		fixture.executor.fields.RequestID != strings.Repeat("ab", 16) ||
		fixture.executor.fields.ClientIP.String() != "203.0.113.40" ||
		fixture.executor.principal.UserID != testUserIDV2 {
		t.Fatalf("command binding drifted: %+v", fixture.executor.fields)
	}
	response := recorder.Body.String()
	for _, forbidden := range []string{carriers.proof, carriers.binding, testIdempotencyV2, "private_key", "certificate_der"} {
		if strings.Contains(response, forbidden) || strings.Contains(fmt.Sprintf("%+v", fixture.executor.fields), forbidden) {
			t.Fatalf("secret carrier escaped boundary: %q", forbidden)
		}
	}
	if recorder.Header().Get("Cache-Control") != "no-store" ||
		recorder.Header().Get(RequestIDHeaderName) != strings.Repeat("ab", 16) ||
		!strings.Contains(response, testManifestSHA256V2) || !strings.Contains(response, testSPKISHA256V2) {
		t.Fatalf("unexpected response headers/body: %v %s", recorder.Header(), response)
	}
}

func TestHandlerV2RejectsMalformedBoundaryBeforeAuthority(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*http.Request)
		body   string
		status int
	}{
		{name: "query", mutate: func(request *http.Request) { request.URL.RawQuery = "force=true" }, status: 400},
		{name: "wrong path", mutate: func(request *http.Request) { request.URL.Path += "/extra" }, status: 400},
		{name: "wrong method", mutate: func(request *http.Request) { request.Method = http.MethodPut }, status: 405},
		{name: "duplicate proof", mutate: func(request *http.Request) { request.Header.Add(StepUpProofHeaderName, "duplicate") }, status: 403},
		{name: "short idempotency", mutate: func(request *http.Request) { request.Header.Set(IdempotencyHeaderName, "short") }, status: 400},
		{name: "encoded", mutate: func(request *http.Request) { request.Header.Set("Content-Encoding", "gzip") }, status: 400},
		{name: "bad origin", mutate: func(request *http.Request) { request.Header.Set("Origin", "https://evil.example") }, status: 403},
		{name: "duplicate field", body: `{"command_id":"a","command_id":"b","command_sha256":"` + testCommandSHA256V2 + `","reason":"long enough reason"}`, status: 400},
		{name: "unknown secret field", body: `{"command_id":"` + testCommandIDV2 + `","command_sha256":"` + testCommandSHA256V2 + `","reason":"long enough reason","private_key":"forbidden"}`, status: 400},
		{name: "missing field", body: `{"command_id":"` + testCommandIDV2 + `","command_sha256":"` + testCommandSHA256V2 + `"}`, status: 400},
		{name: "trailing document", body: validBodyV2() + `{}`, status: 400},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newHandlerFixtureV2(t)
			body := test.body
			if body == "" {
				body = validBodyV2()
			}
			request, _ := validRequestV2(t, body)
			if test.mutate != nil {
				test.mutate(request)
			}
			recorder := httptest.NewRecorder()
			fixture.handler.ServeHTTP(recorder, request)
			if recorder.Code != test.status || fixture.executor.calls != 0 {
				t.Fatalf("status=%d calls=%d body=%s", recorder.Code, fixture.executor.calls, recorder.Body.String())
			}
		})
	}
}

func TestHandlerV2MapsWriterErrorsFailClosed(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{name: "forbidden", err: credentialrotationwriterv2.ErrWriterForbiddenV2, status: 403, code: "FORBIDDEN"},
		{name: "invariant", err: credentialrotationwriterv2.ErrWriterInvariantV2, status: 503, code: "TEMPORARILY_UNAVAILABLE"},
		{name: "unavailable", err: credentialrotationwriterv2.ErrWriterUnavailableV2, status: 503, code: "TEMPORARILY_UNAVAILABLE"},
		{name: "joined unknown", err: errors.Join(credentialrotationwriterv2.ErrWriterForbiddenV2, credentialrotationwriterv2.ErrWriterUnavailableV2), status: 503, code: "TEMPORARILY_UNAVAILABLE"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newHandlerFixtureV2(t)
			fixture.executor.err = test.err
			request, _ := validRequestV2(t, validBodyV2())
			recorder := httptest.NewRecorder()
			fixture.handler.ServeHTTP(recorder, request)
			if recorder.Code != test.status || fixture.executor.calls != 1 || !strings.Contains(recorder.Body.String(), test.code) {
				t.Fatalf("status=%d calls=%d body=%s", recorder.Code, fixture.executor.calls, recorder.Body.String())
			}
		})
	}
}

func TestHandlerV2ConfigurationAndBodyHelpersFailClosed(t *testing.T) {
	if _, err := NewV2(nil, nil, nil, nil, OptionsV2{}); !errors.Is(err, ErrInvalidHTTPConfigV2) {
		t.Fatalf("nil writer error=%v", err)
	}
	fixture := newHandlerFixtureV2(t)
	for _, raw := range []string{
		`[]`, `null`, `{"command_id":1,"command_sha256":"` + testCommandSHA256V2 + `","reason":"long enough reason"}`,
		`{"command_id":"x","command_sha256":"` + testCommandSHA256V2 + `","reason":null}`,
	} {
		if _, valid := decodeCommandPayloadV2([]byte(raw)); valid {
			t.Fatalf("invalid payload accepted: %s", raw)
		}
	}
	request, _ := validRequestV2(t, validBodyV2())
	request.Header[RequestIDHeaderName] = []string{"request-id-0001", "request-id-0002"}
	recorder := httptest.NewRecorder()
	fixture.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || fixture.executor.calls != 0 {
		t.Fatalf("duplicate request ID status=%d calls=%d", recorder.Code, fixture.executor.calls)
	}
}
