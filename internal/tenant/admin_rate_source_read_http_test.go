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

type adminRateSourceReaderFake struct {
	page        Page[RateSource]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminRateSourceReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[RateSource], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

func newAdminRateSourceReadTestHandler(t *testing.T, reader AdminRateSourceReader, principals auth.AdminRequestPrincipalProvider) *AdminRateSourceReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminRateSourceReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct rate source read handler: %v", err)
	}
	return handler
}

// 只允许输出公共非密字段：绝不出现内部 UUID（id / provider_id）、密钥引用 /
// 指纹、自由 metadata 或 merchant 维度。
func assertRateSourceResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "provider_id", "public_metadata", "metadata",
		"credential", "fingerprint", "spki", "merchant_id",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminRateSourceReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	nextCursor := "COINBASE"
	reader := &adminRateSourceReaderFake{page: Page[RateSource]{
		Items:      []RateSource{adminRateSourceReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminRateSourceReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-sources?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateSources(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertRateSourceResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				ProviderCode     string `json:"provider_code"`
				DisplayName      string `json:"display_name"`
				TrustDomain      string `json:"trust_domain"`
				ProviderType     string `json:"provider_type"`
				Status           string `json:"status"`
				StatusReasonCode string `json:"status_reason_code"`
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
	if item.ProviderCode != "COINBASE" || item.DisplayName != "Coinbase Exchange" ||
		item.TrustDomain != "api.coinbase.com" || item.ProviderType != "MARKET_API" ||
		item.Status != "ACTIVE" || item.StatusReasonCode != "" ||
		item.ConfigVersion != 1 ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminRateSourceReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminRateSourceReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRateSourceReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-sources", nil)
			recorder := httptest.NewRecorder()
			handler.ListRateSources(recorder, request)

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
func TestAdminRateSourceReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminRateSourceReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
	handler := newAdminRateSourceReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/rate-sources", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateSources(recorder, request)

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

// 未知查询参数须在服务层之前被拒为 400（来源列表只接受 limit / cursor）。
func TestAdminRateSourceReadHTTPListRejectsUnknownQueryParamBeforeService(t *testing.T) {
	for _, query := range []string{"status=ACTIVE", "provider_type=MARKET_API", "foo=bar"} {
		t.Run(query, func(t *testing.T) {
			reader := &adminRateSourceReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRateSourceReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-sources?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListRateSources(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}
