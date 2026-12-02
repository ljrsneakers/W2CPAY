package manualreviewresolution

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	testAdminOrigin  = "https://admin-pay.example.com"
	testIdempotency  = "01K4MANUALREVIEWKEY"
	testRequestRoute = "/api/admin/v1/invoices/{invoice_no}/actions/resolve-no-valid-payment"
)

type operationsStub struct {
	result        Resolution
	err           error
	calls         int
	input         Input
	authorization *auth.Authorization
	waitForCancel bool
}

func (stub *operationsStub) ResolveNoValidPayment(
	ctx context.Context,
	authorization *auth.Authorization,
	input Input,
) (Resolution, error) {
	stub.calls++
	stub.input = input
	stub.authorization = authorization
	if stub.waitForCancel {
		<-ctx.Done()
		return Resolution{}, ctx.Err()
	}
	return stub.result, stub.err
}

type principalProviderStub struct {
	principal auth.AdminRequestPrincipal
	err       error
	calls     int
}

func (stub *principalProviderStub) ResolveAdminRequestPrincipal(
	_ *http.Request,
) (auth.AdminRequestPrincipal, error) {
	stub.calls++
	return stub.principal, stub.err
}

type clientIPProviderStub struct {
	address netip.Addr
	err     error
	calls   int
}

func (stub *clientIPProviderStub) ResolveManualReviewClientIP(
	_ *http.Request,
) (netip.Addr, error) {
	stub.calls++
	return stub.address, stub.err
}

type httpFixture struct {
	handler    *HTTPHandler
	service    *operationsStub
	principals *principalProviderStub
	clientIPs  *clientIPProviderStub
}

func newHTTPFixture(t *testing.T, timeout time.Duration, entropy io.Reader) httpFixture {
	t.Helper()
	browser, err := auth.NewBrowserSecurity(auth.BrowserSecurityOptions{
		RefreshTTL:     8 * time.Hour,
		AllowedOrigins: []string{testAdminOrigin},
	})
	if err != nil {
		t.Fatalf("NewBrowserSecurity: %v", err)
	}
	authorization := testAuthorization(t, auth.PermissionGrantScopePlatform, "")
	service := &operationsStub{result: Resolution{
		InvoiceNo:      testInvoiceNo,
		PreviousStatus: PreviousStatusManualReview,
		Status:         "PENDING",
		InvoiceVersion: 8,
		Disposition:    DispositionResolved,
		ResolvedAt:     time.Date(2026, 8, 4, 1, 2, 3, 0, time.UTC),
	}}
	principals := &principalProviderStub{principal: auth.AdminRequestPrincipal{
		UserID:        testUserID,
		SessionID:     testSessionID,
		Authorization: authorization,
	}}
	clientIPs := &clientIPProviderStub{address: netip.MustParseAddr("203.0.113.20")}
	handler, err := NewHTTPHandler(
		service,
		principals,
		clientIPs,
		browser,
		HTTPOptions{
			OperationTimeout: timeout,
			MaxBodyBytes:     DefaultMaxBodyBytes,
			RequestIDEntropy: entropy,
		},
	)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	return httpFixture{
		handler:    handler,
		service:    service,
		principals: principals,
		clientIPs:  clientIPs,
	}
}

type requestCarriers struct {
	proof   string
	binding string
	csrf    string
}

func validRequest(t *testing.T, body string) (*http.Request, requestCarriers) {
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
		"https://api-pay.example.com/api/admin/v1/invoices/"+testInvoiceNo+
			"/actions/resolve-no-valid-payment",
		strings.NewReader(body),
	)
	request.SetPathValue("invoice_no", testInvoiceNo)
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	request.Header.Set("Origin", testAdminOrigin)
	request.Header.Set(auth.AdminCSRFHeaderName, csrf)
	request.Header.Set(StepUpProofHeaderName, proof)
	request.Header.Set(IdempotencyHeaderName, testIdempotency)
	request.AddCookie(&http.Cookie{Name: auth.AdminCSRFCookieName, Value: csrf})
	request.AddCookie(&http.Cookie{Name: auth.AdminStepUpBindingCookieName, Value: binding})
	return request, requestCarriers{proof: proof, binding: binding, csrf: csrf}
}

func validBody() string {
	return `{"expected_invoice_version":7,"reason":"Watcher and finality evidence prove no valid payment"}`
}

func TestHTTPHashesAllCarriersAndForwardsStrictInput(t *testing.T) {
	fixture := newHTTPFixture(t, time.Second, bytes.NewReader(bytes.Repeat([]byte{0xab}, 32)))
	body := validBody()
	request, carriers := validRequest(t, body)
	request.Header.Set(RequestIDHeaderName, "request-http-0001")
	recorder := httptest.NewRecorder()

	fixture.handler.ResolveNoValidPayment(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if fixture.service.calls != 1 || fixture.principals.calls != 1 ||
		fixture.clientIPs.calls != 1 {
		t.Fatalf("unexpected calls service=%d principals=%d ips=%d",
			fixture.service.calls, fixture.principals.calls, fixture.clientIPs.calls)
	}
	input := fixture.service.input
	proofHash, _ := auth.HashAdminStepUpProofToken(carriers.proof)
	bindingHash, _ := auth.HashAdminStepUpBrowserBindingToken(carriers.binding)
	if input.UserID != testUserID || input.SessionID != testSessionID ||
		input.InvoiceNo != testInvoiceNo || input.ExpectedVersion != 7 ||
		input.Reason != "Watcher and finality evidence prove no valid payment" ||
		input.StepUpProofHash != proofHash || input.StepUpBindingHash != bindingHash ||
		input.RawBodyHash != sha256.Sum256([]byte(body)) ||
		input.IdempotencyKeyHash != sha256.Sum256([]byte(testIdempotency)) ||
		input.RequestID != "request-http-0001" {
		t.Fatalf("input binding mismatch: %+v", input)
	}
	if !strings.Contains(recorder.Body.String(), `"status":"PENDING"`) ||
		strings.Contains(recorder.Body.String(), testMerchantID) ||
		strings.Contains(recorder.Body.String(), testStoreID) {
		t.Fatalf("unsafe or incomplete response: %s", recorder.Body.String())
	}
}

func TestHTTPRejectsCallerSelectedMoneyOrTargetFacts(t *testing.T) {
	tests := map[string]string{
		"target":  `{"expected_invoice_version":7,"reason":"Evidence proves no valid payment","target_status":"PAID"}`,
		"amount":  `{"expected_invoice_version":7,"reason":"Evidence proves no valid payment","amount":"100"}`,
		"txid":    `{"expected_invoice_version":7,"reason":"Evidence proves no valid payment","txid":"abc"}`,
		"safe-at": `{"expected_invoice_version":7,"reason":"Evidence proves no valid payment","watcher_safe_at":"2026-08-04T00:00:00Z"}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
			request, _ := validRequest(t, body)
			recorder := httptest.NewRecorder()
			fixture.handler.ResolveNoValidPayment(recorder, request)
			if recorder.Code != http.StatusBadRequest || fixture.service.calls != 0 {
				t.Fatalf("status=%d calls=%d body=%s", recorder.Code, fixture.service.calls, recorder.Body.String())
			}
		})
	}
}

func TestHTTPRejectsMalformedOrDuplicateBody(t *testing.T) {
	tests := map[string]string{
		"duplicate":      `{"expected_invoice_version":7,"expected_invoice_\u0076ersion":8,"reason":"Evidence proves no valid payment"}`,
		"missing":        `{"expected_invoice_version":7}`,
		"string-version": `{"expected_invoice_version":"7","reason":"Evidence proves no valid payment"}`,
		"fraction":       `{"expected_invoice_version":7.0,"reason":"Evidence proves no valid payment"}`,
		"trailing":       `{"expected_invoice_version":7,"reason":"Evidence proves no valid payment"} {}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
			request, _ := validRequest(t, body)
			recorder := httptest.NewRecorder()
			fixture.handler.ResolveNoValidPayment(recorder, request)
			if recorder.Code != http.StatusBadRequest || fixture.service.calls != 0 {
				t.Fatalf("status=%d calls=%d body=%s", recorder.Code, fixture.service.calls, recorder.Body.String())
			}
		})
	}
}

func TestHTTPRejectsDuplicateSecurityHeaders(t *testing.T) {
	tests := map[string]func(*http.Request){
		"proof": func(request *http.Request) {
			request.Header.Add(StepUpProofHeaderName, request.Header.Get(StepUpProofHeaderName))
		},
		"case-variant-proof": func(request *http.Request) {
			request.Header["x-w2cpay-step-up"] = []string{request.Header.Get(StepUpProofHeaderName)}
		},
		"idempotency": func(request *http.Request) {
			request.Header.Add(IdempotencyHeaderName, testIdempotency)
		},
		"content-type": func(request *http.Request) {
			request.Header.Add("Content-Type", "application/json")
		},
		"request-id": func(request *http.Request) {
			request.Header.Add(RequestIDHeaderName, "request-two")
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
			request, _ := validRequest(t, validBody())
			request.Header.Set(RequestIDHeaderName, "request-one")
			mutate(request)
			recorder := httptest.NewRecorder()
			fixture.handler.ResolveNoValidPayment(recorder, request)
			if recorder.Code == http.StatusOK || fixture.service.calls != 0 {
				t.Fatalf("duplicate header accepted: status=%d calls=%d", recorder.Code, fixture.service.calls)
			}
		})
	}
}

func TestHTTPRejectsNonCanonicalContentTypeParameters(t *testing.T) {
	for _, contentType := range []string{
		"text/json",
		"application/json; charset=iso-8859-1",
		"application/json; profile=strict",
		"application/json; charset=utf-8; profile=strict",
	} {
		t.Run(contentType, func(t *testing.T) {
			fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
			request, _ := validRequest(t, validBody())
			request.Header.Set("Content-Type", contentType)
			recorder := httptest.NewRecorder()
			fixture.handler.ResolveNoValidPayment(recorder, request)
			if recorder.Code != http.StatusBadRequest || fixture.service.calls != 0 {
				t.Fatalf("content type accepted: status=%d calls=%d", recorder.Code, fixture.service.calls)
			}
		})
	}
}

func TestHTTPRequiresStepUpBrowserBindingAndValidInvoicePath(t *testing.T) {
	tests := map[string]func(*http.Request){
		"missing-proof": func(request *http.Request) { request.Header.Del(StepUpProofHeaderName) },
		"missing-csrf":  func(request *http.Request) { request.Header.Del(auth.AdminCSRFHeaderName) },
		"query":         func(request *http.Request) { request.URL.RawQuery = "target_status=PAID" },
		"invoice":       func(request *http.Request) { request.SetPathValue("invoice_no", "inv_short") },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
			request, _ := validRequest(t, validBody())
			mutate(request)
			recorder := httptest.NewRecorder()
			fixture.handler.ResolveNoValidPayment(recorder, request)
			if recorder.Code == http.StatusOK || fixture.service.calls != 0 {
				t.Fatalf("invalid boundary accepted: status=%d calls=%d", recorder.Code, fixture.service.calls)
			}
		})
	}
}

func TestHTTPMapsReplayAndConflicts(t *testing.T) {
	fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
	fixture.service.result.Disposition = DispositionReplayed
	request, _ := validRequest(t, validBody())
	recorder := httptest.NewRecorder()
	fixture.handler.ResolveNoValidPayment(recorder, request)
	if recorder.Code != http.StatusOK ||
		recorder.Header().Get("X-W2CPay-Idempotent-Replay") != "true" {
		t.Fatalf("replay status=%d headers=%v", recorder.Code, recorder.Header())
	}

	for _, item := range []struct {
		err  error
		code string
	}{
		{ErrIdempotencyConflict, "IDEMPOTENCY_CONFLICT"},
		{ErrVersionConflict, "VERSION_CONFLICT"},
		{ErrInvalidState, "INVALID_STATE"},
	} {
		fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
		fixture.service.err = item.err
		request, _ := validRequest(t, validBody())
		recorder := httptest.NewRecorder()
		fixture.handler.ResolveNoValidPayment(recorder, request)
		if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), item.code) {
			t.Fatalf("err=%v status=%d body=%s", item.err, recorder.Code, recorder.Body.String())
		}
	}
}

func TestHTTPAppliesBoundedOperationTimeout(t *testing.T) {
	fixture := newHTTPFixture(t, 100*time.Millisecond, strings.NewReader(strings.Repeat("a", 32)))
	fixture.service.waitForCancel = true
	request, _ := validRequest(t, validBody())
	recorder := httptest.NewRecorder()
	started := time.Now()
	fixture.handler.ResolveNoValidPayment(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable || time.Since(started) > time.Second {
		t.Fatalf("timeout boundary status=%d elapsed=%s", recorder.Code, time.Since(started))
	}
}

func TestNewHTTPHandlerRejectsInvalidConfiguration(t *testing.T) {
	options := DefaultHTTPOptions()
	if _, err := NewHTTPHandler(nil, nil, nil, nil, options); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("got %v", err)
	}
}

var _ Operations = (*operationsStub)(nil)
var _ auth.AdminRequestPrincipalProvider = (*principalProviderStub)(nil)
var _ ClientIPProvider = (*clientIPProviderStub)(nil)
