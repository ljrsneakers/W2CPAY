package invoicecancel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const testAdminOrigin = "https://admin-pay.example.com"

type operationsStub struct {
	result        Cancellation
	err           error
	calls         int
	input         Input
	authorization *auth.Authorization
	waitForCancel bool
}

func (stub *operationsStub) CancelInvoice(
	ctx context.Context,
	authorization *auth.Authorization,
	input Input,
) (Cancellation, error) {
	stub.calls++
	stub.input = input
	stub.authorization = authorization
	if stub.waitForCancel {
		<-ctx.Done()
		return Cancellation{}, ctx.Err()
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

type httpFixture struct {
	handler    *HTTPHandler
	service    *operationsStub
	principals *principalProviderStub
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
	service := &operationsStub{result: Cancellation{
		InvoiceNo:      testInvoiceNo,
		PreviousStatus: previousStatusPending,
		Status:         cancelledStatus,
		InvoiceVersion: 8,
	}}
	principals := &principalProviderStub{principal: auth.AdminRequestPrincipal{
		UserID:        testUserID,
		Authorization: authorization,
	}}
	handler, err := NewHTTPHandler(
		service,
		principals,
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
	return httpFixture{handler: handler, service: service, principals: principals}
}

func validRequest(t *testing.T, body string) *http.Request {
	t.Helper()
	csrf, err := auth.GenerateCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(
		http.MethodPost,
		"https://api-pay.example.com/api/admin/v1/invoices/"+testInvoiceNo+
			"/actions/cancel",
		strings.NewReader(body),
	)
	request.SetPathValue("invoice_no", testInvoiceNo)
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	request.Header.Set("Origin", testAdminOrigin)
	request.Header.Set(auth.AdminCSRFHeaderName, csrf)
	request.AddCookie(&http.Cookie{Name: auth.AdminCSRFCookieName, Value: csrf})
	return request
}

func validBody() string {
	return `{"expected_invoice_version":7,"reason":"` + testReason + `"}`
}

func TestHTTPForwardsStrictInputAndHidesMerchant(t *testing.T) {
	fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
	request := validRequest(t, validBody())
	request.Header.Set(RequestIDHeaderName, "request-http-0001")
	recorder := httptest.NewRecorder()

	fixture.handler.CancelInvoice(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if fixture.service.calls != 1 || fixture.principals.calls != 1 {
		t.Fatalf("unexpected calls service=%d principals=%d",
			fixture.service.calls, fixture.principals.calls)
	}
	input := fixture.service.input
	if input.UserID != testUserID || input.InvoiceNo != testInvoiceNo ||
		input.ExpectedVersion != 7 || input.Reason != testReason ||
		input.RequestID != "request-http-0001" {
		t.Fatalf("input binding mismatch: %+v", input)
	}
	if recorder.Header().Get(RequestIDHeaderName) != "request-http-0001" {
		t.Fatalf("request id not echoed: %q", recorder.Header().Get(RequestIDHeaderName))
	}
	body := recorder.Body.String()
	if !strings.Contains(body, `"status":"CANCELLED"`) ||
		!strings.Contains(body, `"previous_status":"PENDING"`) ||
		strings.Contains(body, testMerchantID) {
		t.Fatalf("unsafe or incomplete response: %s", body)
	}
}

func TestHTTPRejectsCallerSelectedMoneyOrTargetFacts(t *testing.T) {
	tests := map[string]string{
		"target":     `{"expected_invoice_version":7,"reason":"` + testReason + `","target_status":"PAID"}`,
		"amount":     `{"expected_invoice_version":7,"reason":"` + testReason + `","amount":"100"}`,
		"txid":       `{"expected_invoice_version":7,"reason":"` + testReason + `","txid":"abc"}`,
		"allocation": `{"expected_invoice_version":7,"reason":"` + testReason + `","allocation_id":"x"}`,
		"merchant":   `{"expected_invoice_version":7,"reason":"` + testReason + `","merchant_id":"` + testMerchantID + `"}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
			request := validRequest(t, body)
			recorder := httptest.NewRecorder()
			fixture.handler.CancelInvoice(recorder, request)
			if recorder.Code != http.StatusBadRequest || fixture.service.calls != 0 {
				t.Fatalf("status=%d calls=%d body=%s", recorder.Code, fixture.service.calls, recorder.Body.String())
			}
		})
	}
}

func TestHTTPRejectsMalformedOrDuplicateBody(t *testing.T) {
	tests := map[string]string{
		"duplicate":      `{"expected_invoice_version":7,"expected_invoice_version":8,"reason":"` + testReason + `"}`,
		"missing":        `{"expected_invoice_version":7}`,
		"string-version": `{"expected_invoice_version":"7","reason":"` + testReason + `"}`,
		"fraction":       `{"expected_invoice_version":7.0,"reason":"` + testReason + `"}`,
		"trailing":       `{"expected_invoice_version":7,"reason":"` + testReason + `"} {}`,
		"short-reason":   `{"expected_invoice_version":7,"reason":"short"}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
			request := validRequest(t, body)
			recorder := httptest.NewRecorder()
			fixture.handler.CancelInvoice(recorder, request)
			if recorder.Code != http.StatusBadRequest || fixture.service.calls != 0 {
				t.Fatalf("status=%d calls=%d body=%s", recorder.Code, fixture.service.calls, recorder.Body.String())
			}
		})
	}
}

func TestHTTPRejectsDuplicateHeaders(t *testing.T) {
	tests := map[string]func(*http.Request){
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
			request := validRequest(t, validBody())
			request.Header.Set(RequestIDHeaderName, "request-one")
			mutate(request)
			recorder := httptest.NewRecorder()
			fixture.handler.CancelInvoice(recorder, request)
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
			request := validRequest(t, validBody())
			request.Header.Set("Content-Type", contentType)
			recorder := httptest.NewRecorder()
			fixture.handler.CancelInvoice(recorder, request)
			if recorder.Code != http.StatusBadRequest || fixture.service.calls != 0 {
				t.Fatalf("content type accepted: status=%d calls=%d", recorder.Code, fixture.service.calls)
			}
		})
	}
}

func TestHTTPRequiresBrowserBoundaryAndValidInvoicePath(t *testing.T) {
	tests := map[string]func(*http.Request){
		"missing-csrf":   func(request *http.Request) { request.Header.Del(auth.AdminCSRFHeaderName) },
		"missing-origin": func(request *http.Request) { request.Header.Del("Origin") },
		"query":          func(request *http.Request) { request.URL.RawQuery = "target_status=PAID" },
		"invoice":        func(request *http.Request) { request.SetPathValue("invoice_no", "inv_short") },
		"method":         func(request *http.Request) { request.Method = http.MethodGet },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
			request := validRequest(t, validBody())
			mutate(request)
			recorder := httptest.NewRecorder()
			fixture.handler.CancelInvoice(recorder, request)
			if recorder.Code == http.StatusOK || fixture.service.calls != 0 {
				t.Fatalf("invalid boundary accepted: status=%d calls=%d", recorder.Code, fixture.service.calls)
			}
		})
	}
}

func TestHTTPMapsConflictsAndForbidden(t *testing.T) {
	for _, item := range []struct {
		err    error
		status int
		code   string
	}{
		{ErrVersionConflict, http.StatusConflict, "VERSION_CONFLICT"},
		{ErrInvalidState, http.StatusConflict, "INVALID_STATE"},
		{ErrConflict, http.StatusConflict, "CONFLICT"},
		{ErrNotFound, http.StatusNotFound, "NOT_FOUND"},
		{ErrForbidden, http.StatusForbidden, "FORBIDDEN"},
	} {
		fixture := newHTTPFixture(t, time.Second, strings.NewReader(strings.Repeat("a", 32)))
		fixture.service.err = item.err
		request := validRequest(t, validBody())
		recorder := httptest.NewRecorder()
		fixture.handler.CancelInvoice(recorder, request)
		if recorder.Code != item.status || !strings.Contains(recorder.Body.String(), item.code) {
			t.Fatalf("err=%v status=%d body=%s", item.err, recorder.Code, recorder.Body.String())
		}
	}
}

func TestHTTPAppliesBoundedOperationTimeout(t *testing.T) {
	fixture := newHTTPFixture(t, 100*time.Millisecond, strings.NewReader(strings.Repeat("a", 32)))
	fixture.service.waitForCancel = true
	request := validRequest(t, validBody())
	recorder := httptest.NewRecorder()
	started := time.Now()
	fixture.handler.CancelInvoice(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable || time.Since(started) > time.Second {
		t.Fatalf("timeout boundary status=%d elapsed=%s", recorder.Code, time.Since(started))
	}
}

func TestNewHTTPHandlerRejectsInvalidConfiguration(t *testing.T) {
	options := DefaultHTTPOptions()
	if _, err := NewHTTPHandler(nil, nil, nil, options); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("got %v", err)
	}
}

var _ Operations = (*operationsStub)(nil)
var _ auth.AdminRequestPrincipalProvider = (*principalProviderStub)(nil)
