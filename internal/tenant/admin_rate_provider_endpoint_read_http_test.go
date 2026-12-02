package tenant

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

type adminRateProviderEndpointReaderFake struct {
	page        Page[RateProviderEndpoint]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminRateProviderEndpointReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[RateProviderEndpoint], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

func newAdminRateProviderEndpointReadTestHandler(t *testing.T, reader AdminRateProviderEndpointReader, principals auth.AdminRequestPrincipalProvider) *AdminRateProviderEndpointReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminRateProviderEndpointReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct rate provider endpoint read handler: %v", err)
	}
	return handler
}

// adminRateProviderEndpointReadSample 返回一个通过 validRateProviderEndpoint 的
// HTTPS_JSON 样例端点配置（host / port / base_path 齐备）。
func adminRateProviderEndpointReadSample() RateProviderEndpoint {
	return RateProviderEndpoint{
		ProviderCode:     "COINBASE",
		EndpointCode:     "SPOT_TICKER",
		EndpointKind:     "HTTPS_JSON",
		Host:             "api.coinbase.com",
		Port:             443,
		BasePath:         "/v2/prices",
		AuthScheme:       "API_KEY_HEADER",
		ConnectTimeoutMs: 2000,
		RequestTimeoutMs: 3000,
		MaxResponseBytes: 65536,
		MaxRedirects:     0,
		Status:           "ACTIVE",
		ConfigVersion:    1,
		CreatedAt:        time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:        time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
		StatusChangedAt:  time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现内部 UUID（id / provider_id）、密材料
// （credential_secret_ref / credential_fingerprint_sha256 / tls_spki_sha256）、
// 未授权载荷（public_metadata）或任何 merchant 维度字段。
func assertRateProviderEndpointResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "provider_id",
		"credential_secret_ref", "credential_fingerprint", "tls_spki",
		"public_metadata",
		"merchant_id", "merchant_no", "store_id",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminRateProviderEndpointReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	nextCursor := encodeRateProviderEndpointCursor(rateProviderEndpointTestID2)
	reader := &adminRateProviderEndpointReaderFake{page: Page[RateProviderEndpoint]{
		Items:      []RateProviderEndpoint{adminRateProviderEndpointReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminRateProviderEndpointReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-endpoints?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateProviderEndpoints(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertRateProviderEndpointResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				ProviderCode     string `json:"provider_code"`
				EndpointCode     string `json:"endpoint_code"`
				EndpointKind     string `json:"endpoint_kind"`
				Host             string `json:"host"`
				Port             int    `json:"port"`
				BasePath         string `json:"base_path"`
				AuthScheme       string `json:"auth_scheme"`
				ConnectTimeoutMs int    `json:"connect_timeout_ms"`
				RequestTimeoutMs int    `json:"request_timeout_ms"`
				MaxResponseBytes int    `json:"max_response_bytes"`
				MaxRedirects     int    `json:"max_redirects"`
				Status           string `json:"status"`
				ConfigVersion    int    `json:"config_version"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 1 {
		t.Fatalf("unexpected data: %#v", envelope)
	}
	item := envelope.Data.Items[0]
	if item.ProviderCode != "COINBASE" || item.EndpointCode != "SPOT_TICKER" ||
		item.EndpointKind != "HTTPS_JSON" || item.Host != "api.coinbase.com" ||
		item.Port != 443 || item.BasePath != "/v2/prices" ||
		item.AuthScheme != "API_KEY_HEADER" ||
		item.ConnectTimeoutMs != 2000 || item.RequestTimeoutMs != 3000 ||
		item.MaxResponseBytes != 65536 || item.MaxRedirects != 0 ||
		item.Status != "ACTIVE" || item.ConfigVersion != 1 ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminRateProviderEndpointReadHTTPServiceErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"forbidden", ErrForbidden, http.StatusForbidden},
		{"not found", ErrNotFound, http.StatusNotFound},
		{"invalid", ErrInvalidRequest, http.StatusBadRequest},
		{"unavailable", ErrUnavailable, http.StatusServiceUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminRateProviderEndpointReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRateProviderEndpointReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-endpoints", nil)
			recorder := httptest.NewRecorder()
			handler.ListRateProviderEndpoints(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输非法时必须先于主体解析和服务层被拒绝（无路径参数，仅方法一维）。
func TestAdminRateProviderEndpointReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminRateProviderEndpointReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
	handler := newAdminRateProviderEndpointReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/rate-provider-endpoints", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateProviderEndpoints(recorder, request)

	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusMethodNotAllowed, recorder.Body.String())
	}
	if recorder.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("Allow=%q want GET", recorder.Header().Get("Allow"))
	}
	if reader.calls != 0 || principals.calls != 0 {
		t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
	}
}

// 未知查询参数须在服务层之前被拒为 400（端点列表只接受 limit / cursor）。
func TestAdminRateProviderEndpointReadHTTPListRejectsUnknownQueryParamBeforeService(t *testing.T) {
	for _, query := range []string{"status=ACTIVE", "provider_code=COINBASE", "foo=bar"} {
		t.Run(query, func(t *testing.T) {
			reader := &adminRateProviderEndpointReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRateProviderEndpointReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-endpoints?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListRateProviderEndpoints(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 端到端：merchant 范围的 setting.read 授权经真实服务层平台范围断言 fail-closed，
// HTTP 层须映射为 403，且绝不触达仓储。
func TestAdminRateProviderEndpointReadHTTPMerchantScopeForbidden(t *testing.T) {
	repository := &rateProviderEndpointRepositoryFake{rows: []rateProviderEndpointRow{rateProviderEndpointTestRow(t, rateProviderEndpointTestID1)}}
	service, err := NewAdminRateProviderEndpointService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: currencyMerchantScopedAuthorization(t)}}
	handler := newAdminRateProviderEndpointReadTestHandler(t, service, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-endpoints", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateProviderEndpoints(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status=%d want=403 body=%q", recorder.Code, recorder.Body.String())
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched on merchant-scoped authorization: calls=%d", repository.listCalls)
	}
}
