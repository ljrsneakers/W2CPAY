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

type adminCurrencyReaderFake struct {
	page        Page[PricingCurrency]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminCurrencyReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[PricingCurrency], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

func newAdminCurrencyReadTestHandler(t *testing.T, reader AdminCurrencyReader, principals auth.AdminRequestPrincipalProvider) *AdminCurrencyReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminCurrencyReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct currency read handler: %v", err)
	}
	return handler
}

// adminCurrencyReadTestAuthorization 授予平台范围的 setting.read（计价币种复用
// 平台配置读权限，无独立权限；本 helper 在同包 HTTP 与服务测试间共享）。
func adminCurrencyReadTestAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionSettingRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionSettingRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	return authorization
}

// adminCurrencyReadSample 返回一个通过 validPricingCurrency 的样例币种。
func adminCurrencyReadSample() PricingCurrency {
	return PricingCurrency{
		Code:                "USDT",
		Kind:                "CRYPTO",
		Name:                "Tether USD",
		Symbol:              "₮",
		DisplayDecimals:     2,
		CalculationDecimals: 6,
		Status:              "ACTIVE",
		CreatedAt:           time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:           time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现内部 UUID（id）或自由 metadata。
func assertCurrencyResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "currency_id", "metadata", "merchant_id",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminCurrencyReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	reader := &adminCurrencyReaderFake{page: Page[PricingCurrency]{
		Items:      []PricingCurrency{adminCurrencyReadSample()},
		NextCursor: "USDT",
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminCurrencyReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/currencies?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListCurrencies(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertCurrencyResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				Code                string `json:"code"`
				Kind                string `json:"kind"`
				Name                string `json:"name"`
				Symbol              string `json:"symbol"`
				DisplayDecimals     int    `json:"display_decimals"`
				CalculationDecimals int    `json:"calculation_decimals"`
				Status              string `json:"status"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 1 ||
		envelope.Data.Items[0].Code != "USDT" ||
		envelope.Data.Items[0].Kind != "CRYPTO" ||
		envelope.Data.Items[0].Name != "Tether USD" ||
		envelope.Data.Items[0].DisplayDecimals != 2 ||
		envelope.Data.Items[0].CalculationDecimals != 6 ||
		envelope.Data.Items[0].Status != "ACTIVE" ||
		envelope.Data.NextCursor != "USDT" {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

// symbol 为空（DDL DEFAULT ”）时应被 omitempty 剔除，空列表页仍正常返回 200。
func TestAdminCurrencyReadHTTPListOmitsAbsentSymbol(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	sample := adminCurrencyReadSample()
	sample.Symbol = ""
	reader := &adminCurrencyReaderFake{page: Page[PricingCurrency]{Items: []PricingCurrency{sample}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminCurrencyReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/currencies", nil)
	recorder := httptest.NewRecorder()
	handler.ListCurrencies(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), "symbol") {
		t.Fatalf("omitempty field symbol present when empty: %s", recorder.Body.String())
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminCurrencyReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminCurrencyReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminCurrencyReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/currencies", nil)
			recorder := httptest.NewRecorder()
			handler.ListCurrencies(recorder, request)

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
func TestAdminCurrencyReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminCurrencyReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
	handler := newAdminCurrencyReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/currencies", nil)
	recorder := httptest.NewRecorder()
	handler.ListCurrencies(recorder, request)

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

// 未知查询参数须在服务层之前被拒为 400（币种列表只接受 limit / cursor）。
func TestAdminCurrencyReadHTTPListRejectsUnknownQueryParamBeforeService(t *testing.T) {
	for _, query := range []string{"status=ACTIVE", "kind=CRYPTO", "foo=bar"} {
		t.Run(query, func(t *testing.T) {
			reader := &adminCurrencyReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminCurrencyReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/currencies?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListCurrencies(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}
