package tenant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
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
	adminWriteHTTPOrigin         = "https://admin-pay.example.com"
	adminWriteHTTPIdempotencyKey = "01K4ADMINWRITEKEY"
)

type adminWriteOperationsStub struct {
	merchantResult         CreateMerchantResult
	merchantErr            error
	storeResult            CreateStoreResult
	storeErr               error
	merchantCalls          int
	storeCalls             int
	merchantInput          CreateMerchantCommand
	storeInput             CreateStoreCommand
	updateMerchantResult   MerchantMutationResult
	updateMerchantErr      error
	activateMerchantResult MerchantMutationResult
	activateMerchantErr    error
	updateStoreResult      StoreMutationResult
	updateStoreErr         error
	activateStoreResult    StoreMutationResult
	activateStoreErr       error
	updateMerchantCalls    int
	activateMerchantCalls  int
	updateStoreCalls       int
	activateStoreCalls     int
	updateMerchantInput    UpdateMerchantCommand
	activateMerchantInput  ActivateMerchantCommand
	updateStoreInput       UpdateStoreCommand
	activateStoreInput     ActivateStoreCommand
}

func (stub *adminWriteOperationsStub) CreateMerchant(
	_ context.Context,
	_ *auth.Authorization,
	command CreateMerchantCommand,
) (CreateMerchantResult, error) {
	stub.merchantCalls++
	stub.merchantInput = command
	return stub.merchantResult, stub.merchantErr
}

func (stub *adminWriteOperationsStub) CreateStore(
	_ context.Context,
	_ *auth.Authorization,
	command CreateStoreCommand,
) (CreateStoreResult, error) {
	stub.storeCalls++
	stub.storeInput = command
	return stub.storeResult, stub.storeErr
}

func (stub *adminWriteOperationsStub) UpdateMerchant(
	_ context.Context,
	_ *auth.Authorization,
	command UpdateMerchantCommand,
) (MerchantMutationResult, error) {
	stub.updateMerchantCalls++
	stub.updateMerchantInput = command
	return stub.updateMerchantResult, stub.updateMerchantErr
}

func (stub *adminWriteOperationsStub) ActivateMerchant(
	_ context.Context,
	_ *auth.Authorization,
	command ActivateMerchantCommand,
) (MerchantMutationResult, error) {
	stub.activateMerchantCalls++
	stub.activateMerchantInput = command
	return stub.activateMerchantResult, stub.activateMerchantErr
}

func (stub *adminWriteOperationsStub) UpdateStore(
	_ context.Context,
	_ *auth.Authorization,
	command UpdateStoreCommand,
) (StoreMutationResult, error) {
	stub.updateStoreCalls++
	stub.updateStoreInput = command
	return stub.updateStoreResult, stub.updateStoreErr
}

func (stub *adminWriteOperationsStub) ActivateStore(
	_ context.Context,
	_ *auth.Authorization,
	command ActivateStoreCommand,
) (StoreMutationResult, error) {
	stub.activateStoreCalls++
	stub.activateStoreInput = command
	return stub.activateStoreResult, stub.activateStoreErr
}

type adminWritePrincipalProviderStub struct {
	principal auth.AdminRequestPrincipal
	err       error
	calls     int
}

func (stub *adminWritePrincipalProviderStub) ResolveAdminRequestPrincipal(
	_ *http.Request,
) (auth.AdminRequestPrincipal, error) {
	stub.calls++
	return stub.principal, stub.err
}

type adminWriteClientIPProviderStub struct {
	address netip.Addr
	err     error
	calls   int
}

func (stub *adminWriteClientIPProviderStub) ResolveAdminWriteClientIP(
	_ *http.Request,
) (netip.Addr, error) {
	stub.calls++
	return stub.address, stub.err
}

type adminWriteHTTPFixture struct {
	handler    *AdminWriteHTTPHandler
	service    *adminWriteOperationsStub
	principals *adminWritePrincipalProviderStub
	clientIPs  *adminWriteClientIPProviderStub
}

func newAdminWriteHTTPFixture(
	t *testing.T,
	entropy io.Reader,
) adminWriteHTTPFixture {
	t.Helper()
	browser, err := auth.NewBrowserSecurity(auth.BrowserSecurityOptions{
		RefreshTTL:     8 * time.Hour,
		AllowedOrigins: []string{adminWriteHTTPOrigin},
	})
	if err != nil {
		t.Fatalf("NewBrowserSecurity: %v", err)
	}
	authorization, err := auth.NewAuthorization(
		[]string{permissionMerchantWrite, permissionStoreWrite},
		[]auth.PermissionGrant{
			{
				Permission: permissionMerchantWrite,
				Scope:      auth.PermissionGrantScopePlatform,
			},
			{
				Permission: permissionStoreWrite,
				Scope:      auth.PermissionGrantScopePlatform,
			},
		},
	)
	if err != nil {
		t.Fatalf("NewAuthorization: %v", err)
	}
	service := &adminWriteOperationsStub{
		merchantResult: CreateMerchantResult{
			Merchant: validAdminWriteTestMerchant(),
		},
		storeResult: CreateStoreResult{
			Store: validAdminWriteTestStore(),
		},
		updateMerchantResult: MerchantMutationResult{
			Merchant: func() Merchant {
				item := validAdminWriteTestMerchant()
				item.Version = 2
				return item
			}(),
		},
		activateMerchantResult: MerchantMutationResult{
			Merchant: func() Merchant {
				item := validAdminWriteTestMerchant()
				item.Status = "ACTIVE"
				item.Version = 2
				return item
			}(),
		},
		updateStoreResult: StoreMutationResult{
			Store: func() Store {
				item := validAdminWriteTestStore()
				item.Version = 2
				return item
			}(),
		},
		activateStoreResult: StoreMutationResult{
			Store: func() Store {
				item := validAdminWriteTestStore()
				item.Status = "ACTIVE"
				item.Version = 2
				return item
			}(),
		},
	}
	principals := &adminWritePrincipalProviderStub{
		principal: auth.AdminRequestPrincipal{
			UserID:        adminWriteTestUserID,
			SessionID:     adminWriteTestSessionID,
			Authorization: authorization,
		},
	}
	clientIPs := &adminWriteClientIPProviderStub{
		address: netip.MustParseAddr("203.0.113.20"),
	}
	handler, err := NewAdminWriteHTTPHandler(
		service,
		principals,
		clientIPs,
		browser,
		AdminWriteHTTPOptions{
			OperationTimeout: time.Second,
			RequestIDEntropy: entropy,
		},
	)
	if err != nil {
		t.Fatalf("NewAdminWriteHTTPHandler: %v", err)
	}
	return adminWriteHTTPFixture{
		handler:    handler,
		service:    service,
		principals: principals,
		clientIPs:  clientIPs,
	}
}

type adminWriteRequestCarriers struct {
	proof   string
	binding string
	csrf    string
}

func newValidAdminWriteHTTPRequest(
	t *testing.T,
	target string,
	body string,
) (*http.Request, adminWriteRequestCarriers) {
	t.Helper()
	proof, _, err := auth.GenerateAdminStepUpProofToken()
	if err != nil {
		t.Fatalf("GenerateAdminStepUpProofToken: %v", err)
	}
	binding, _, err := auth.GenerateAdminStepUpBrowserBindingToken()
	if err != nil {
		t.Fatalf("GenerateAdminStepUpBrowserBindingToken: %v", err)
	}
	csrf, err := auth.GenerateCSRFToken()
	if err != nil {
		t.Fatalf("GenerateCSRFToken: %v", err)
	}
	request := httptest.NewRequest(
		http.MethodPost,
		target,
		strings.NewReader(body),
	)
	request.Header.Set("Content-Type", "application/json; charset=utf-8")
	request.Header.Set("Origin", adminWriteHTTPOrigin)
	request.Header.Set(auth.AdminCSRFHeaderName, csrf)
	request.Header.Set(AdminStepUpProofHeaderName, proof)
	request.Header.Set(AdminIdempotencyHeaderName, adminWriteHTTPIdempotencyKey)
	request.AddCookie(&http.Cookie{
		Name:  auth.AdminCSRFCookieName,
		Value: csrf,
	})
	request.AddCookie(&http.Cookie{
		Name:  auth.AdminStepUpBindingCookieName,
		Value: binding,
	})
	return request, adminWriteRequestCarriers{
		proof:   proof,
		binding: binding,
		csrf:    csrf,
	}
}

func validAdminWriteMerchantBody() string {
	return `{"name":"Merchant One","timezone":"UTC","default_pricing_currency":"USDT","default_markup_bps":125,"reason":"Create first merchant"}`
}

func validAdminWriteStoreBody() string {
	return `{"name":"Store One","domain":"shop.example.com","default_pricing_currency":"BTC","matching_mode":"SHARED_EXACT","invoice_ttl_seconds":900,"late_payment_window_seconds":86400,"markup_bps":50,"reason":"Create crypto-priced store"}`
}

func TestAdminWriteHTTPCreateMerchantHashesCarriersAndRawBody(t *testing.T) {
	entropy := bytes.NewReader(bytes.Repeat([]byte{0xab}, 64))
	fixture := newAdminWriteHTTPFixture(t, entropy)
	body := validAdminWriteMerchantBody()
	request, carriers := newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/api/admin/v1/merchants",
		body,
	)
	recorder := httptest.NewRecorder()

	fixture.handler.CreateMerchant(recorder, request)

	if recorder.Code != http.StatusCreated || fixture.service.merchantCalls != 1 {
		t.Fatalf(
			"status=%d body=%s calls=%d",
			recorder.Code,
			recorder.Body.String(),
			fixture.service.merchantCalls,
		)
	}
	command := fixture.service.merchantInput
	wantProof, _ := auth.HashAdminStepUpProofToken(carriers.proof)
	wantBinding, _ :=
		auth.HashAdminStepUpBrowserBindingToken(carriers.binding)
	if command.StepUpProofHash != wantProof ||
		command.StepUpBindingHash != wantBinding ||
		command.RawBodyHash != sha256.Sum256([]byte(body)) ||
		command.IdempotencyKeyHash !=
			sha256.Sum256([]byte(adminWriteHTTPIdempotencyKey)) {
		t.Fatalf("unexpected hashes: %+v", command)
	}
	if command.PricingCurrency != "USDT" ||
		command.RequestID != strings.Repeat("ab", 16) ||
		command.ClientIP.String() != "203.0.113.20" {
		t.Fatalf("unexpected canonical command: %+v", command)
	}
	commandDump := fmt.Sprintf("%+v", command)
	responseDump := recorder.Body.String()
	for _, plaintext := range []string{
		carriers.proof,
		carriers.binding,
		adminWriteHTTPIdempotencyKey,
	} {
		if strings.Contains(commandDump, plaintext) ||
			strings.Contains(responseDump, plaintext) {
			t.Fatalf("plaintext carrier escaped boundary: %q", plaintext)
		}
	}
	if recorder.Header().Get("Cache-Control") != "no-store" ||
		recorder.Header().Get("X-Content-Type-Options") != "nosniff" ||
		recorder.Header().Get(AdminRequestIDHeaderName) !=
			strings.Repeat("ab", 16) {
		t.Fatalf("unsafe success headers: %#v", recorder.Header())
	}
}

func TestAdminWriteHTTPCreateStoreAcceptsCryptoPricingCurrency(t *testing.T) {
	fixture := newAdminWriteHTTPFixture(
		t,
		bytes.NewReader(bytes.Repeat([]byte{0xcd}, 64)),
	)
	request, _ := newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/api/admin/v1/merchants/m_test/stores",
		validAdminWriteStoreBody(),
	)
	request.SetPathValue("merchant_no", "m_test")
	recorder := httptest.NewRecorder()

	fixture.handler.CreateStore(recorder, request)

	if recorder.Code != http.StatusCreated ||
		fixture.service.storeCalls != 1 ||
		fixture.service.storeInput.PricingCurrency != "BTC" ||
		fixture.service.storeInput.MerchantNo != "m_test" {
		t.Fatalf(
			"status=%d body=%s calls=%d command=%+v",
			recorder.Code,
			recorder.Body.String(),
			fixture.service.storeCalls,
			fixture.service.storeInput,
		)
	}
}

func TestAdminWriteHTTPReplaysReturn200AndMarker(t *testing.T) {
	fixture := newAdminWriteHTTPFixture(
		t,
		bytes.NewReader(bytes.Repeat([]byte{0xef}, 64)),
	)
	fixture.service.merchantResult.Replayed = true
	request, _ := newValidAdminWriteHTTPRequest(
		t,
		"https://api-pay.example.com/api/admin/v1/merchants",
		validAdminWriteMerchantBody(),
	)
	recorder := httptest.NewRecorder()

	fixture.handler.CreateMerchant(recorder, request)

	if recorder.Code != http.StatusOK ||
		recorder.Header().Get("X-W2CPay-Idempotent-Replayed") != "true" {
		t.Fatalf("status=%d headers=%v", recorder.Code, recorder.Header())
	}
}

func TestAdminWriteHTTPRejectsStrictJSONAndTransportViolations(t *testing.T) {
	tooLarge := `{"name":"` +
		strings.Repeat("a", maxAdminWriteHTTPBodyBytes) +
		`"}`
	tests := []struct {
		name   string
		body   string
		mutate func(*http.Request)
	}{
		{name: "empty body", body: ""},
		{name: "top-level array", body: `[]`},
		{name: "unknown field", body: strings.TrimSuffix(validAdminWriteMerchantBody(), "}") + `,"extra":1}`},
		{name: "duplicate field", body: strings.Replace(validAdminWriteMerchantBody(), `"name":"Merchant One"`, `"name":"Merchant One","name":"Other"`, 1)},
		{name: "trailing JSON", body: validAdminWriteMerchantBody() + `{}`},
		{name: "missing required", body: `{"name":"Merchant One"}`},
		{name: "null field", body: strings.Replace(validAdminWriteMerchantBody(), `"name":"Merchant One"`, `"name":null`, 1)},
		{name: "non-integer", body: strings.Replace(validAdminWriteMerchantBody(), `"default_markup_bps":125`, `"default_markup_bps":1.25`, 1)},
		{name: "oversized body", body: tooLarge},
		{name: "name leading whitespace", body: strings.Replace(validAdminWriteMerchantBody(), `"Merchant One"`, `" Merchant One"`, 1)},
		{name: "timezone trailing whitespace", body: strings.Replace(validAdminWriteMerchantBody(), `"UTC"`, `"UTC "`, 1)},
		{name: "currency whitespace", body: strings.Replace(validAdminWriteMerchantBody(), `"USDT"`, `" USDT"`, 1)},
		{name: "reason whitespace", body: strings.Replace(validAdminWriteMerchantBody(), `"Create first merchant"`, `"Create first merchant "`, 1)},
		{name: "reason API secret", body: strings.Replace(validAdminWriteMerchantBody(), `"Create first merchant"`, `"Leaked w2c_sk_live_abcdef"`, 1)},
		{name: "reason compact JWT", body: strings.Replace(validAdminWriteMerchantBody(), `"Create first merchant"`, `"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.0123456789abcdef"`, 1)},
		{name: "lowercase currency", body: strings.Replace(validAdminWriteMerchantBody(), `"USDT"`, `"usdt"`, 1)},
		{name: "control in name", body: strings.Replace(validAdminWriteMerchantBody(), `"Merchant One"`, `"Merchant\nOne"`, 1)},
		{name: "bad timezone", body: strings.Replace(validAdminWriteMerchantBody(), `"UTC"`, `"Missing/Zone"`, 1)},
		{name: "markup too high", body: strings.Replace(validAdminWriteMerchantBody(), `125`, `10001`, 1)},
		{name: "query", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.URL.RawQuery = "unexpected=1"
		}},
		{name: "empty query marker", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.URL.ForceQuery = true
		}},
		{name: "invalid utf8", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Body = io.NopCloser(bytes.NewReader([]byte{0xff}))
			request.ContentLength = 1
		}},
		{name: "content encoding", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Header.Set("Content-Encoding", "gzip")
		}},
		{name: "empty content encoding header", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Header["Content-Encoding"] = []string{}
		}},
		{name: "transfer encoding field", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.TransferEncoding = []string{"chunked"}
		}},
		{name: "transfer encoding header", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Header.Set("Transfer-Encoding", "chunked")
		}},
		{name: "empty transfer encoding header", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Header["Transfer-Encoding"] = []string{}
		}},
		{name: "trailer field", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Trailer = http.Header{"X-Checksum": []string{"later"}}
		}},
		{name: "trailer header", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Header.Set("Trailer", "X-Checksum")
		}},
		{name: "empty trailer header", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Header["Trailer"] = []string{}
		}},
		{name: "expect header", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Header.Set("Expect", "100-continue")
		}},
		{name: "empty expect header", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Header["Expect"] = []string{}
		}},
		{name: "wrong content type", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Header.Set("Content-Type", "text/plain")
		}},
		{name: "unsupported content type parameter", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Header.Set("Content-Type", "application/json; profile=x")
		}},
		{name: "duplicate content type", body: validAdminWriteMerchantBody(), mutate: func(request *http.Request) {
			request.Header.Add("Content-Type", "application/json")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminWriteHTTPFixture(
				t,
				bytes.NewReader(bytes.Repeat([]byte{1}, 64)),
			)
			request, _ := newValidAdminWriteHTTPRequest(
				t,
				"https://api-pay.example.com/api/admin/v1/merchants",
				test.body,
			)
			if test.mutate != nil {
				test.mutate(request)
			}
			recorder := httptest.NewRecorder()
			fixture.handler.CreateMerchant(recorder, request)
			if recorder.Code != http.StatusBadRequest ||
				fixture.service.merchantCalls != 0 {
				t.Fatalf(
					"status=%d body=%s calls=%d",
					recorder.Code,
					recorder.Body.String(),
					fixture.service.merchantCalls,
				)
			}
			assertAdminWriteHTTPRejectionHeaders(t, recorder)
		})
	}
}

func TestAdminWriteHTTPRejectsInvalidStoreFields(t *testing.T) {
	tests := []struct {
		name string
		old  string
		new  string
	}{
		{name: "name whitespace", old: `"Store One"`, new: `" Store One"`},
		{name: "uppercase domain", old: `"shop.example.com"`, new: `"Shop.example.com"`},
		{name: "single-label domain", old: `"shop.example.com"`, new: `"localhost"`},
		{name: "empty domain label", old: `"shop.example.com"`, new: `"shop..example.com"`},
		{name: "bad matching", old: `"SHARED_EXACT"`, new: `" SHARED_EXACT"`},
		{name: "ttl too low", old: `900`, new: `59`},
		{name: "late too high", old: `86400`, new: `2592001`},
		{name: "negative markup", old: `50`, new: `-1`},
		{name: "reason whitespace", old: `"Create crypto-priced store"`, new: `"Create crypto-priced store "`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminWriteHTTPFixture(
				t,
				bytes.NewReader(bytes.Repeat([]byte{2}, 64)),
			)
			request, _ := newValidAdminWriteHTTPRequest(
				t,
				"https://api-pay.example.com/api/admin/v1/merchants/m_test/stores",
				strings.Replace(validAdminWriteStoreBody(), test.old, test.new, 1),
			)
			request.SetPathValue("merchant_no", "m_test")
			recorder := httptest.NewRecorder()
			fixture.handler.CreateStore(recorder, request)
			if recorder.Code != http.StatusBadRequest ||
				fixture.service.storeCalls != 0 {
				t.Fatalf(
					"status=%d body=%s calls=%d",
					recorder.Code,
					recorder.Body.String(),
					fixture.service.storeCalls,
				)
			}
		})
	}
}

func TestAdminWriteHTTPRejectsDuplicateAndMalformedCarriers(t *testing.T) {
	tests := []struct {
		name       string
		wantStatus int
		mutate     func(*http.Request)
	}{
		{name: "missing proof", wantStatus: http.StatusForbidden, mutate: func(request *http.Request) {
			request.Header.Del(AdminStepUpProofHeaderName)
		}},
		{name: "duplicate proof", wantStatus: http.StatusForbidden, mutate: func(request *http.Request) {
			request.Header.Add(AdminStepUpProofHeaderName, request.Header.Get(AdminStepUpProofHeaderName))
		}},
		{name: "case variant proof", wantStatus: http.StatusForbidden, mutate: func(request *http.Request) {
			request.Header["x-w2cpay-step-up"] = []string{request.Header.Get(AdminStepUpProofHeaderName)}
		}},
		{name: "comma proof", wantStatus: http.StatusForbidden, mutate: func(request *http.Request) {
			value := request.Header.Get(AdminStepUpProofHeaderName)
			request.Header.Set(AdminStepUpProofHeaderName, value+","+value)
		}},
		{name: "duplicate binding cookie", wantStatus: http.StatusForbidden, mutate: func(request *http.Request) {
			for _, cookie := range request.Cookies() {
				if cookie.Name == auth.AdminStepUpBindingCookieName {
					request.AddCookie(cookie)
				}
			}
		}},
		{name: "missing origin", wantStatus: http.StatusForbidden, mutate: func(request *http.Request) {
			request.Header.Del("Origin")
		}},
		{name: "missing csrf", wantStatus: http.StatusForbidden, mutate: func(request *http.Request) {
			request.Header.Del(auth.AdminCSRFHeaderName)
		}},
		{name: "short idempotency", wantStatus: http.StatusBadRequest, mutate: func(request *http.Request) {
			request.Header.Set(AdminIdempotencyHeaderName, "too-short")
		}},
		{name: "whitespace idempotency", wantStatus: http.StatusBadRequest, mutate: func(request *http.Request) {
			request.Header.Set(AdminIdempotencyHeaderName, "invalid key with whitespace")
		}},
		{name: "comma idempotency", wantStatus: http.StatusBadRequest, mutate: func(request *http.Request) {
			request.Header.Set(AdminIdempotencyHeaderName, "invalid,key,12345")
		}},
		{name: "duplicate idempotency", wantStatus: http.StatusBadRequest, mutate: func(request *http.Request) {
			request.Header.Add(AdminIdempotencyHeaderName, adminWriteHTTPIdempotencyKey)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminWriteHTTPFixture(
				t,
				bytes.NewReader(bytes.Repeat([]byte{3}, 64)),
			)
			request, _ := newValidAdminWriteHTTPRequest(
				t,
				"https://api-pay.example.com/api/admin/v1/merchants",
				validAdminWriteMerchantBody(),
			)
			test.mutate(request)
			recorder := httptest.NewRecorder()
			fixture.handler.CreateMerchant(recorder, request)
			if recorder.Code != test.wantStatus ||
				fixture.service.merchantCalls != 0 {
				t.Fatalf(
					"status=%d body=%s calls=%d",
					recorder.Code,
					recorder.Body.String(),
					fixture.service.merchantCalls,
				)
			}
			assertAdminWriteHTTPRejectionHeaders(t, recorder)
		})
	}
}

func TestAdminWriteHTTPRequestIDValidationAndEntropyFailure(t *testing.T) {
	t.Run("valid caller ID", func(t *testing.T) {
		fixture := newAdminWriteHTTPFixture(t, bytes.NewReader(nil))
		request, _ := newValidAdminWriteHTTPRequest(
			t,
			"https://api-pay.example.com/api/admin/v1/merchants",
			validAdminWriteMerchantBody(),
		)
		request.Header.Set(AdminRequestIDHeaderName, "caller.request-1")
		recorder := httptest.NewRecorder()
		fixture.handler.CreateMerchant(recorder, request)
		if recorder.Code != http.StatusCreated ||
			fixture.service.merchantInput.RequestID != "caller.request-1" {
			t.Fatalf("status=%d command=%+v", recorder.Code, fixture.service.merchantInput)
		}
	})

	for _, test := range []struct {
		name   string
		mutate func(*http.Request)
	}{
		{name: "invalid characters", mutate: func(request *http.Request) {
			request.Header.Set(AdminRequestIDHeaderName, "unsafe/request")
		}},
		{name: "non alphanumeric first character", mutate: func(request *http.Request) {
			request.Header.Set(AdminRequestIDHeaderName, "-caller-request")
		}},
		{name: "duplicate", mutate: func(request *http.Request) {
			request.Header.Add(AdminRequestIDHeaderName, "first")
			request.Header.Add(AdminRequestIDHeaderName, "second")
		}},
		{name: "present without value", mutate: func(request *http.Request) {
			request.Header[AdminRequestIDHeaderName] = []string{}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminWriteHTTPFixture(
				t,
				bytes.NewReader(bytes.Repeat([]byte{4}, 64)),
			)
			request, _ := newValidAdminWriteHTTPRequest(
				t,
				"https://api-pay.example.com/api/admin/v1/merchants",
				validAdminWriteMerchantBody(),
			)
			test.mutate(request)
			recorder := httptest.NewRecorder()
			fixture.handler.CreateMerchant(recorder, request)
			if recorder.Code != http.StatusBadRequest ||
				fixture.service.merchantCalls != 0 {
				t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
			}
		})
	}

	t.Run("entropy failure", func(t *testing.T) {
		fixture := newAdminWriteHTTPFixture(
			t,
			&adminWriteFailingReader{},
		)
		request, _ := newValidAdminWriteHTTPRequest(
			t,
			"https://api-pay.example.com/api/admin/v1/merchants",
			validAdminWriteMerchantBody(),
		)
		recorder := httptest.NewRecorder()
		fixture.handler.CreateMerchant(recorder, request)
		if recorder.Code != http.StatusServiceUnavailable ||
			fixture.service.merchantCalls != 0 {
			t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
		}
	})
}

type adminWriteFailingReader struct{}

func (*adminWriteFailingReader) Read([]byte) (int, error) {
	return 0, errors.New("entropy unavailable")
}

func TestAdminWriteHTTPAcceptsFiatAndCryptoCodeSyntax(t *testing.T) {
	for _, code := range []string{"USD", "EUR", "USDT", "BTC", "USDC2"} {
		t.Run(code, func(t *testing.T) {
			payload, ok := decodeCreateMerchantPayload([]byte(strings.Replace(
				validAdminWriteMerchantBody(),
				`"USDT"`,
				`"`+code+`"`,
				1,
			)))
			if !ok || payload.pricingCurrency != code {
				t.Fatalf("payload=%+v valid=%v", payload, ok)
			}
		})
	}
}

func TestAdminWriteHTTPMapsServiceErrors(t *testing.T) {
	for _, test := range []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{name: "invalid", err: ErrInvalidRequest, wantStatus: http.StatusBadRequest, wantCode: "INVALID_REQUEST"},
		{name: "forbidden", err: ErrForbidden, wantStatus: http.StatusForbidden, wantCode: "FORBIDDEN"},
		{name: "step-up", err: ErrAdminWriteStepUpRejected, wantStatus: http.StatusForbidden, wantCode: "STEP_UP_REJECTED"},
		{name: "not found", err: ErrNotFound, wantStatus: http.StatusNotFound, wantCode: "RESOURCE_NOT_FOUND"},
		{name: "conflict", err: ErrAdminWriteConflict, wantStatus: http.StatusConflict, wantCode: "WRITE_CONFLICT"},
		{name: "unknown", err: errors.New("database detail"), wantStatus: http.StatusServiceUnavailable, wantCode: "TEMPORARILY_UNAVAILABLE"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAdminWriteHTTPFixture(
				t,
				bytes.NewReader(bytes.Repeat([]byte{5}, 64)),
			)
			fixture.service.merchantErr = test.err
			request, _ := newValidAdminWriteHTTPRequest(
				t,
				"https://api-pay.example.com/api/admin/v1/merchants",
				validAdminWriteMerchantBody(),
			)
			recorder := httptest.NewRecorder()
			fixture.handler.CreateMerchant(recorder, request)
			if recorder.Code != test.wantStatus ||
				!strings.Contains(recorder.Body.String(), `"`+test.wantCode+`"`) ||
				strings.Contains(recorder.Body.String(), "database detail") {
				t.Fatalf(
					"status=%d body=%s",
					recorder.Code,
					recorder.Body.String(),
				)
			}
		})
	}
}

func TestAdminWriteHTTPRejectsUnsafeUserAgent(t *testing.T) {
	for _, value := range []string{
		"bad\nagent",
		strings.Repeat("a", 513),
		"Authorization: Bearer copied-token",
		"w2c_sk_live_0123456789",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.0123456789abcdef",
	} {
		fixture := newAdminWriteHTTPFixture(
			t,
			bytes.NewReader(bytes.Repeat([]byte{6}, 64)),
		)
		request, _ := newValidAdminWriteHTTPRequest(
			t,
			"https://api-pay.example.com/api/admin/v1/merchants",
			validAdminWriteMerchantBody(),
		)
		request.Header["User-Agent"] = []string{value}
		recorder := httptest.NewRecorder()
		fixture.handler.CreateMerchant(recorder, request)
		if recorder.Code != http.StatusBadRequest ||
			fixture.service.merchantCalls != 0 {
			t.Fatalf("value length=%d status=%d", len(value), recorder.Code)
		}
	}
}

func TestAdminWriteHTTPConstructorRejectsNilDependencies(t *testing.T) {
	browser, err := auth.NewBrowserSecurity(auth.BrowserSecurityOptions{
		RefreshTTL:     time.Hour,
		AllowedOrigins: []string{adminWriteHTTPOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	var service *adminWriteOperationsStub
	_, err = NewAdminWriteHTTPHandler(
		service,
		&adminWritePrincipalProviderStub{},
		&adminWriteClientIPProviderStub{},
		browser,
		DefaultAdminWriteHTTPOptions(),
	)
	if !errors.Is(err, ErrInvalidAdminWriteHTTPConfig) {
		t.Fatalf("error=%v", err)
	}
}

func assertAdminWriteHTTPRejectionHeaders(
	t *testing.T,
	recorder *httptest.ResponseRecorder,
) {
	t.Helper()
	if recorder.Header().Get("Cache-Control") != "no-store" ||
		recorder.Header().Get("Pragma") != "no-cache" ||
		recorder.Header().Get("X-Content-Type-Options") != "nosniff" ||
		recorder.Header().Get("Content-Type") !=
			"application/json; charset=utf-8" {
		t.Fatalf("unsafe rejection headers: %#v", recorder.Header())
	}
}
