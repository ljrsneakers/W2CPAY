package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	adminReadTestMerchantNo = "m_publicMerchant"
	adminReadTestStoreNo    = "s_publicStore"
	adminReadTestKeyID      = "w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

type adminReadServiceCall struct {
	method        string
	authorization *auth.Authorization
	merchantNo    string
	storeNo       string
	keyID         string
	options       ListOptions
}

type adminReadServiceFake struct {
	calls []adminReadServiceCall

	merchants Page[Merchant]
	merchant  Merchant
	stores    Page[Store]
	store     Store
	apiKeys   Page[APIKeyMetadata]
	apiKey    APIKeyMetadata
	err       error

	listMerchantsFunc func(
		context.Context,
		*auth.Authorization,
		ListOptions,
	) (Page[Merchant], error)
}

func (fake *adminReadServiceFake) ListMerchants(
	ctx context.Context,
	authorization *auth.Authorization,
	options ListOptions,
) (Page[Merchant], error) {
	fake.calls = append(fake.calls, adminReadServiceCall{
		method:        "ListMerchants",
		authorization: authorization,
		options:       options,
	})
	if fake.listMerchantsFunc != nil {
		return fake.listMerchantsFunc(ctx, authorization, options)
	}
	return fake.merchants, fake.err
}

func (fake *adminReadServiceFake) GetMerchant(
	_ context.Context,
	authorization *auth.Authorization,
	merchantNo string,
) (Merchant, error) {
	fake.calls = append(fake.calls, adminReadServiceCall{
		method:        "GetMerchant",
		authorization: authorization,
		merchantNo:    merchantNo,
	})
	return fake.merchant, fake.err
}

func (fake *adminReadServiceFake) ListStores(
	_ context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	options ListOptions,
) (Page[Store], error) {
	fake.calls = append(fake.calls, adminReadServiceCall{
		method:        "ListStores",
		authorization: authorization,
		merchantNo:    merchantNo,
		options:       options,
	})
	return fake.stores, fake.err
}

func (fake *adminReadServiceFake) GetStore(
	_ context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	storeNo string,
) (Store, error) {
	fake.calls = append(fake.calls, adminReadServiceCall{
		method:        "GetStore",
		authorization: authorization,
		merchantNo:    merchantNo,
		storeNo:       storeNo,
	})
	return fake.store, fake.err
}

func (fake *adminReadServiceFake) ListAPIKeys(
	_ context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	storeNo string,
	options ListOptions,
) (Page[APIKeyMetadata], error) {
	fake.calls = append(fake.calls, adminReadServiceCall{
		method:        "ListAPIKeys",
		authorization: authorization,
		merchantNo:    merchantNo,
		storeNo:       storeNo,
		options:       options,
	})
	return fake.apiKeys, fake.err
}

func (fake *adminReadServiceFake) GetAPIKey(
	_ context.Context,
	authorization *auth.Authorization,
	merchantNo string,
	storeNo string,
	keyID string,
) (APIKeyMetadata, error) {
	fake.calls = append(fake.calls, adminReadServiceCall{
		method:        "GetAPIKey",
		authorization: authorization,
		merchantNo:    merchantNo,
		storeNo:       storeNo,
		keyID:         keyID,
	})
	return fake.apiKey, fake.err
}

type adminReadPrincipalProviderFake struct {
	principal auth.AdminRequestPrincipal
	err       error
	calls     int
	request   *http.Request
}

func (fake *adminReadPrincipalProviderFake) ResolveAdminRequestPrincipal(
	request *http.Request,
) (auth.AdminRequestPrincipal, error) {
	fake.calls++
	fake.request = request
	return fake.principal, fake.err
}

func TestAdminReadHTTPMethodsForwardPathsQueriesAndAuthorization(t *testing.T) {
	authorization := adminReadTestAuthorization(t)

	tests := []struct {
		name     string
		target   string
		path     map[string]string
		invoke   func(*AdminReadHTTPHandler, http.ResponseWriter, *http.Request)
		wantCall adminReadServiceCall
	}{
		{
			name:   "list merchants",
			target: "/api/admin/v1/merchants?limit=100&cursor=m_after",
			invoke: (*AdminReadHTTPHandler).ListMerchants,
			wantCall: adminReadServiceCall{
				method:  "ListMerchants",
				options: ListOptions{Limit: 100, After: "m_after"},
			},
		},
		{
			name:   "get merchant",
			target: "/api/admin/v1/merchants/" + adminReadTestMerchantNo,
			path:   map[string]string{"merchant_no": adminReadTestMerchantNo},
			invoke: (*AdminReadHTTPHandler).GetMerchant,
			wantCall: adminReadServiceCall{
				method:     "GetMerchant",
				merchantNo: adminReadTestMerchantNo,
			},
		},
		{
			name:   "list stores",
			target: "/api/admin/v1/merchants/" + adminReadTestMerchantNo + "/stores?limit=17&cursor=s_after",
			path:   map[string]string{"merchant_no": adminReadTestMerchantNo},
			invoke: (*AdminReadHTTPHandler).ListStores,
			wantCall: adminReadServiceCall{
				method:     "ListStores",
				merchantNo: adminReadTestMerchantNo,
				options:    ListOptions{Limit: 17, After: "s_after"},
			},
		},
		{
			name:   "get store",
			target: "/api/admin/v1/merchants/" + adminReadTestMerchantNo + "/stores/" + adminReadTestStoreNo,
			path: map[string]string{
				"merchant_no": adminReadTestMerchantNo,
				"store_no":    adminReadTestStoreNo,
			},
			invoke: (*AdminReadHTTPHandler).GetStore,
			wantCall: adminReadServiceCall{
				method:     "GetStore",
				merchantNo: adminReadTestMerchantNo,
				storeNo:    adminReadTestStoreNo,
			},
		},
		{
			name:   "list API keys",
			target: "/api/admin/v1/merchants/" + adminReadTestMerchantNo + "/stores/" + adminReadTestStoreNo + "/api-keys?limit=3&cursor=key_after",
			path: map[string]string{
				"merchant_no": adminReadTestMerchantNo,
				"store_no":    adminReadTestStoreNo,
			},
			invoke: (*AdminReadHTTPHandler).ListAPIKeys,
			wantCall: adminReadServiceCall{
				method:     "ListAPIKeys",
				merchantNo: adminReadTestMerchantNo,
				storeNo:    adminReadTestStoreNo,
				options:    ListOptions{Limit: 3, After: "key_after"},
			},
		},
		{
			name:   "get API key",
			target: "/api/admin/v1/merchants/" + adminReadTestMerchantNo + "/stores/" + adminReadTestStoreNo + "/api-keys/" + adminReadTestKeyID,
			path: map[string]string{
				"merchant_no": adminReadTestMerchantNo,
				"store_no":    adminReadTestStoreNo,
				"key_id":      adminReadTestKeyID,
			},
			invoke: (*AdminReadHTTPHandler).GetAPIKey,
			wantCall: adminReadServiceCall{
				method:     "GetAPIKey",
				merchantNo: adminReadTestMerchantNo,
				storeNo:    adminReadTestStoreNo,
				keyID:      adminReadTestKeyID,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &adminReadServiceFake{}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{
					Authorization: authorization,
				},
			}
			handler := newAdminReadHTTPTestHandler(t, service, principals, time.Second)
			request := httptest.NewRequest(http.MethodGet, test.target, nil)
			for name, value := range test.path {
				request.SetPathValue(name, value)
			}
			recorder := httptest.NewRecorder()

			test.invoke(handler, recorder, request)

			if recorder.Code != http.StatusOK {
				t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
			}
			if principals.calls != 1 || len(service.calls) != 1 {
				t.Fatalf(
					"principal calls=%d service calls=%d",
					principals.calls,
					len(service.calls),
				)
			}
			got := service.calls[0]
			if got.method != test.wantCall.method ||
				got.authorization != authorization ||
				got.merchantNo != test.wantCall.merchantNo ||
				got.storeNo != test.wantCall.storeNo ||
				got.keyID != test.wantCall.keyID ||
				got.options != test.wantCall.options {
				t.Fatalf("call=%#v want=%#v", got, test.wantCall)
			}
		})
	}
}

func TestAdminReadHTTPListDefaultAndMaximumLimit(t *testing.T) {
	tests := []struct {
		name       string
		query      string
		wantOption ListOptions
	}{
		{
			name:       "default delegated as zero value",
			wantOption: ListOptions{},
		},
		{
			name:       "maximum with cursor",
			query:      "?limit=100&cursor=m_after",
			wantOption: ListOptions{Limit: 100, After: "m_after"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &adminReadServiceFake{}
			principals := adminReadTestPrincipalProvider(t)
			handler := newAdminReadHTTPTestHandler(t, service, principals, time.Second)
			request := httptest.NewRequest(
				http.MethodGet,
				"/api/admin/v1/merchants"+test.query,
				nil,
			)
			recorder := httptest.NewRecorder()

			handler.ListMerchants(recorder, request)

			if recorder.Code != http.StatusOK || len(service.calls) != 1 {
				t.Fatalf(
					"status=%d calls=%d body=%q",
					recorder.Code,
					len(service.calls),
					recorder.Body.String(),
				)
			}
			if service.calls[0].options != test.wantOption {
				t.Fatalf(
					"options=%#v want=%#v",
					service.calls[0].options,
					test.wantOption,
				)
			}
		})
	}
}

func TestAdminReadHTTPRejectsInvalidTransportBeforePrincipal(t *testing.T) {
	longCursor := strings.Repeat("a", 129)
	tests := []struct {
		name       string
		method     string
		target     string
		body       string
		detail     bool
		wantStatus int
	}{
		{name: "wrong method", method: http.MethodPost, target: "/api/admin/v1/merchants", wantStatus: http.StatusMethodNotAllowed},
		{name: "GET body", method: http.MethodGet, target: "/api/admin/v1/merchants", body: "x", wantStatus: http.StatusBadRequest},
		{name: "unknown query", method: http.MethodGet, target: "/api/admin/v1/merchants?status=ACTIVE", wantStatus: http.StatusBadRequest},
		{name: "duplicate limit", method: http.MethodGet, target: "/api/admin/v1/merchants?limit=1&limit=2", wantStatus: http.StatusBadRequest},
		{name: "duplicate cursor", method: http.MethodGet, target: "/api/admin/v1/merchants?cursor=m_a&cursor=m_b", wantStatus: http.StatusBadRequest},
		{name: "malformed query escape", method: http.MethodGet, target: "/api/admin/v1/merchants?cursor=%zz", wantStatus: http.StatusBadRequest},
		{name: "empty limit", method: http.MethodGet, target: "/api/admin/v1/merchants?limit=", wantStatus: http.StatusBadRequest},
		{name: "zero limit", method: http.MethodGet, target: "/api/admin/v1/merchants?limit=0", wantStatus: http.StatusBadRequest},
		{name: "leading zero limit", method: http.MethodGet, target: "/api/admin/v1/merchants?limit=01", wantStatus: http.StatusBadRequest},
		{name: "signed limit", method: http.MethodGet, target: "/api/admin/v1/merchants?limit=%2B1", wantStatus: http.StatusBadRequest},
		{name: "negative limit", method: http.MethodGet, target: "/api/admin/v1/merchants?limit=-1", wantStatus: http.StatusBadRequest},
		{name: "over maximum limit", method: http.MethodGet, target: "/api/admin/v1/merchants?limit=101", wantStatus: http.StatusBadRequest},
		{name: "empty cursor", method: http.MethodGet, target: "/api/admin/v1/merchants?cursor=", wantStatus: http.StatusBadRequest},
		{name: "spaced cursor", method: http.MethodGet, target: "/api/admin/v1/merchants?cursor=%20m_after", wantStatus: http.StatusBadRequest},
		{name: "long cursor", method: http.MethodGet, target: "/api/admin/v1/merchants?cursor=" + longCursor, wantStatus: http.StatusBadRequest},
		{name: "detail query", method: http.MethodGet, target: "/api/admin/v1/merchants/m_public?limit=1", detail: true, wantStatus: http.StatusBadRequest},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &adminReadServiceFake{}
			principals := adminReadTestPrincipalProvider(t)
			handler := newAdminReadHTTPTestHandler(t, service, principals, time.Second)
			var body *strings.Reader
			if test.body == "" {
				body = strings.NewReader("")
			} else {
				body = strings.NewReader(test.body)
			}
			request := httptest.NewRequest(test.method, test.target, body)
			recorder := httptest.NewRecorder()

			if test.detail {
				handler.GetMerchant(recorder, request)
			} else {
				handler.ListMerchants(recorder, request)
			}

			if recorder.Code != test.wantStatus {
				t.Fatalf(
					"status=%d want=%d body=%q",
					recorder.Code,
					test.wantStatus,
					recorder.Body.String(),
				)
			}
			if principals.calls != 0 || len(service.calls) != 0 {
				t.Fatalf(
					"invalid transport reached dependencies: principal=%d service=%d",
					principals.calls,
					len(service.calls),
				)
			}
			assertAdminReadSecurityHeaders(t, recorder)
			if test.wantStatus == http.StatusMethodNotAllowed &&
				recorder.Header().Get("Allow") != http.MethodGet {
				t.Fatalf("Allow=%q", recorder.Header().Get("Allow"))
			}
		})
	}
}

func TestAdminReadHTTPMapsServiceErrors(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   string
	}{
		{name: "invalid", err: fmt.Errorf("wrapped: %w", ErrInvalidRequest), wantStatus: http.StatusBadRequest, wantCode: "INVALID_REQUEST"},
		{name: "forbidden", err: fmt.Errorf("wrapped: %w", ErrForbidden), wantStatus: http.StatusForbidden, wantCode: "FORBIDDEN"},
		{name: "not found", err: fmt.Errorf("wrapped: %w", ErrNotFound), wantStatus: http.StatusNotFound, wantCode: "RESOURCE_NOT_FOUND"},
		{name: "unavailable", err: fmt.Errorf("wrapped: %w", ErrUnavailable), wantStatus: http.StatusServiceUnavailable, wantCode: "TEMPORARILY_UNAVAILABLE"},
		{name: "unknown", err: errors.New("database details must not escape"), wantStatus: http.StatusServiceUnavailable, wantCode: "TEMPORARILY_UNAVAILABLE"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &adminReadServiceFake{err: test.err}
			principals := adminReadTestPrincipalProvider(t)
			handler := newAdminReadHTTPTestHandler(t, service, principals, time.Second)
			request := httptest.NewRequest(
				http.MethodGet,
				"/api/admin/v1/merchants",
				nil,
			)
			recorder := httptest.NewRecorder()

			handler.ListMerchants(recorder, request)

			if recorder.Code != test.wantStatus ||
				!strings.Contains(
					recorder.Body.String(),
					`"code":"`+test.wantCode+`"`,
				) {
				t.Fatalf(
					"status=%d body=%q",
					recorder.Code,
					recorder.Body.String(),
				)
			}
			if strings.Contains(recorder.Body.String(), "database details") {
				t.Fatal("internal error detail escaped")
			}
			assertAdminReadSecurityHeaders(t, recorder)
		})
	}
}

func TestAdminReadHTTPRejectsUnavailablePrincipal(t *testing.T) {
	authorization := adminReadTestAuthorization(t)
	tests := []struct {
		name      string
		principal auth.AdminRequestPrincipal
		err       error
	}{
		{
			name: "resolver error",
			principal: auth.AdminRequestPrincipal{
				Authorization: authorization,
			},
			err: errors.New("principal unavailable"),
		},
		{name: "nil authorization"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &adminReadServiceFake{}
			principals := &adminReadPrincipalProviderFake{
				principal: test.principal,
				err:       test.err,
			}
			handler := newAdminReadHTTPTestHandler(t, service, principals, time.Second)
			request := httptest.NewRequest(
				http.MethodGet,
				"/api/admin/v1/merchants",
				nil,
			)
			recorder := httptest.NewRecorder()

			handler.ListMerchants(recorder, request)

			if recorder.Code != http.StatusServiceUnavailable ||
				!strings.Contains(
					recorder.Body.String(),
					`"code":"TEMPORARILY_UNAVAILABLE"`,
				) {
				t.Fatalf(
					"status=%d body=%q",
					recorder.Code,
					recorder.Body.String(),
				)
			}
			if principals.calls != 1 || len(service.calls) != 0 {
				t.Fatalf(
					"principal calls=%d service calls=%d",
					principals.calls,
					len(service.calls),
				)
			}
		})
	}
}

func TestAdminReadHTTPConstructorRejectsInvalidAndTypedNilDependencies(
	t *testing.T,
) {
	service := &adminReadServiceFake{}
	principals := adminReadTestPrincipalProvider(t)
	var nilService *adminReadServiceFake
	var nilPrincipals *adminReadPrincipalProviderFake

	tests := []struct {
		name       string
		service    AdminReadService
		principals auth.AdminRequestPrincipalProvider
		timeout    time.Duration
	}{
		{name: "nil service", principals: principals, timeout: time.Second},
		{name: "typed nil service", service: nilService, principals: principals, timeout: time.Second},
		{name: "nil principals", service: service, timeout: time.Second},
		{name: "typed nil principals", service: service, principals: nilPrincipals, timeout: time.Second},
		{name: "zero timeout", service: service, principals: principals},
		{name: "below minimum", service: service, principals: principals, timeout: minAdminReadOperationTimeout - time.Millisecond},
		{name: "above maximum", service: service, principals: principals, timeout: maxAdminReadOperationTimeout + time.Millisecond},
		{name: "fractional milliseconds", service: service, principals: principals, timeout: time.Second + time.Nanosecond},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, err := NewAdminReadHTTPHandler(
				test.service,
				test.principals,
				AdminReadHTTPOptions{OperationTimeout: test.timeout},
			)
			if handler != nil || !errors.Is(err, ErrInvalidAdminReadHTTPConfig) {
				t.Fatalf("handler=%#v error=%v", handler, err)
			}
		})
	}
}

func TestAdminReadHTTPOperationTimeoutFailsClosed(t *testing.T) {
	service := &adminReadServiceFake{}
	var sawDeadline bool
	service.listMerchantsFunc = func(
		ctx context.Context,
		_ *auth.Authorization,
		_ ListOptions,
	) (Page[Merchant], error) {
		_, sawDeadline = ctx.Deadline()
		<-ctx.Done()
		return Page[Merchant]{}, ctx.Err()
	}
	principals := adminReadTestPrincipalProvider(t)
	handler := newAdminReadHTTPTestHandler(
		t,
		service,
		principals,
		minAdminReadOperationTimeout,
	)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/merchants",
		nil,
	)
	recorder := httptest.NewRecorder()
	started := time.Now()

	handler.ListMerchants(recorder, request)

	if recorder.Code != http.StatusServiceUnavailable ||
		!strings.Contains(
			recorder.Body.String(),
			`"code":"TEMPORARILY_UNAVAILABLE"`,
		) {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if !sawDeadline {
		t.Fatal("service context had no operation deadline")
	}
	if elapsed := time.Since(started); elapsed < 80*time.Millisecond ||
		elapsed > 2*time.Second {
		t.Fatalf("operation timeout elapsed=%s", elapsed)
	}
	if principals.calls != 1 || len(service.calls) != 1 {
		t.Fatalf(
			"principal calls=%d service calls=%d",
			principals.calls,
			len(service.calls),
		)
	}
	assertAdminReadSecurityHeaders(t, recorder)
}

func TestAdminReadHTTPSuccessIsNoStoreAndDoesNotLeakSecretMaterial(
	t *testing.T,
) {
	now := time.Date(2026, 7, 29, 15, 30, 0, 0, time.UTC)
	service := &adminReadServiceFake{
		apiKey: APIKeyMetadata{
			MerchantNo:        adminReadTestMerchantNo,
			StoreNo:           adminReadTestStoreNo,
			KeyID:             adminReadTestKeyID,
			SecretFingerprint: "0123456789abcdef",
			Permissions:       []string{"payment_intent.create"},
			AllowedIPs:        []string{"192.0.2.0/24"},
			Status:            "ACTIVE",
			Version:           1,
			CreatedAt:         now,
			UpdatedAt:         now,
		},
	}
	principals := adminReadTestPrincipalProvider(t)
	handler := newAdminReadHTTPTestHandler(t, service, principals, time.Second)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/merchants/"+adminReadTestMerchantNo+
			"/stores/"+adminReadTestStoreNo+
			"/api-keys/"+adminReadTestKeyID,
		nil,
	)
	request.SetPathValue("merchant_no", adminReadTestMerchantNo)
	request.SetPathValue("store_no", adminReadTestStoreNo)
	request.SetPathValue("key_id", adminReadTestKeyID)
	recorder := httptest.NewRecorder()

	handler.GetAPIKey(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	assertAdminReadSecurityHeaders(t, recorder)
	var envelope map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if envelope["success"] != true {
		t.Fatalf("success=%v body=%q", envelope["success"], recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, forbidden := range []string{
		"019fa8ff-1234-7123-8123-1234567890ab",
		`"id":`,
		`"merchant_id":`,
		`"store_id":`,
		`"secret":`,
		`"secret_ciphertext":`,
		`"secret_nonce":`,
		`"secret_hash":`,
		`"ciphertext":`,
		`"nonce":`,
		`"hash":`,
		`"checkout_settings":`,
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("response contains forbidden material %q: %s", forbidden, body)
		}
	}
	if !strings.Contains(body, `"secret_fingerprint":"0123456789abcdef"`) {
		t.Fatalf("safe fingerprint metadata missing: %s", body)
	}
}

func assertAdminReadSecurityHeaders(
	t *testing.T,
	recorder *httptest.ResponseRecorder,
) {
	t.Helper()
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q", got)
	}
	if got := recorder.Header().Get("Pragma"); got != "no-cache" {
		t.Fatalf("Pragma=%q", got)
	}
	if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q", got)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type=%q", got)
	}
}

func newAdminReadHTTPTestHandler(
	t *testing.T,
	service AdminReadService,
	principals auth.AdminRequestPrincipalProvider,
	timeout time.Duration,
) *AdminReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminReadHTTPHandler(
		service,
		principals,
		AdminReadHTTPOptions{OperationTimeout: timeout},
	)
	if err != nil {
		t.Fatalf("construct handler: %v", err)
	}
	return handler
}

func adminReadTestPrincipalProvider(
	t *testing.T,
) *adminReadPrincipalProviderFake {
	t.Helper()
	return &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: adminReadTestAuthorization(t),
		},
	}
}

func adminReadTestAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{
		permissionMerchantRead,
		permissionStoreRead,
		permissionAPIKeyRead,
	}
	grants := make([]auth.PermissionGrant, 0, len(permissions))
	for _, permission := range permissions {
		grants = append(grants, auth.PermissionGrant{
			Permission: permission,
			Scope:      auth.PermissionGrantScopePlatform,
		})
	}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	return authorization
}
