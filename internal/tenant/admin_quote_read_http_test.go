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

const adminQuoteReadTestInvoiceNo = "inv_0123456789abcdef"

type adminQuoteReaderFake struct {
	single       InvoiceExchangeRateQuote
	err          error
	calls        int
	gotAuth      *auth.Authorization
	gotInvoiceNo string
}

func (f *adminQuoteReaderFake) Resolve(_ context.Context, a *auth.Authorization, invoiceNo string) (InvoiceExchangeRateQuote, error) {
	f.calls++
	f.gotAuth = a
	f.gotInvoiceNo = invoiceNo
	return f.single, f.err
}

func newAdminQuoteReadTestHandler(t *testing.T, reader AdminQuoteReader, principals auth.AdminRequestPrincipalProvider) *AdminQuoteReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminQuoteReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct quote read handler: %v", err)
	}
	return handler
}

// adminQuoteReadTestAuthorization 授予平台范围的 invoice.read（报价复用发票读权限，
// 无独立权限）。
func adminQuoteReadTestAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	permissions := []string{permissionInvoiceRead}
	grants := []auth.PermissionGrant{{
		Permission: permissionInvoiceRead,
		Scope:      auth.PermissionGrantScopePlatform,
	}}
	authorization, err := auth.NewAuthorization(permissions, grants)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	return authorization
}

func adminQuoteDetailRequest(invoiceNo string) *http.Request {
	// 真实处理器仅通过 r.PathValue 读取 invoice_no，故请求行固定为合法字符串，
	// 再以 SetPathValue 显式注入（可能非法的）invoice_no，避免非法路径参数直接
	// 拼进请求行时 httptest.NewRequest 自身 panic。详情端点绝不接受查询串。
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/admin/v1/invoices/"+adminQuoteReadTestInvoiceNo+"/exchange-rate-quote",
		nil,
	)
	request.SetPathValue("invoice_no", invoiceNo)
	return request
}

func adminQuoteReadSample() InvoiceExchangeRateQuote {
	return InvoiceExchangeRateQuote{
		InvoiceNo:               adminQuoteReadTestInvoiceNo,
		QuoteNo:                 "quote_0123456789abcdef",
		PairConfigVersion:       1,
		Rate:                    "7.150000000000000000",
		SourceName:              "binance",
		MinRateSnapshot:         "7.000000000000000000",
		MaxRateSnapshot:         "7.300000000000000000",
		SourceObservedAt:        time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		SourceValidUntil:        time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
		PlatformMarkupBps:       50,
		MerchantMarkupBps:       100,
		StoreMarkupBps:          0,
		RoundingMode:            "CEILING",
		QuotedPricingAmount:     "100.000000000000000000",
		CalculatedPaymentAmount: "715.000000000000000000",
		ExpiresAt:               time.Date(2026, 1, 2, 3, 30, 0, 0, time.UTC),
		ConsumedAt:              nil,
		CreatedAt:               time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID 或未授权的原始来源汇率载荷。
// 精确检索带引号的键 "id"（其前一字符不是引号，故不会误匹配 "quote_no" 等），
// 并检索具体内部列名 pricing_currency_id / rate_pair_id / payment_chain_asset_id /
// exchange_rate_quote_id，以及未授权列 source_rates。
func assertQuoteResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "pricing_currency_id", "rate_pair_id",
		"payment_chain_asset_id", "exchange_rate_quote_id", "source_rates",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminQuoteReadHTTPDetailReturnsQuote(t *testing.T) {
	authorization := adminQuoteReadTestAuthorization(t)
	reader := &adminQuoteReaderFake{single: adminQuoteReadSample()}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminQuoteReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.GetQuote(recorder, adminQuoteDetailRequest(adminQuoteReadTestInvoiceNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization ||
		reader.gotInvoiceNo != adminQuoteReadTestInvoiceNo {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertQuoteResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			InvoiceNo               string `json:"invoice_no"`
			QuoteNo                 string `json:"quote_no"`
			PairConfigVersion       int    `json:"pair_config_version"`
			Rate                    string `json:"rate"`
			SourceName              string `json:"source_name"`
			MinRateSnapshot         string `json:"min_rate_snapshot"`
			MaxRateSnapshot         string `json:"max_rate_snapshot"`
			PlatformMarkupBps       int    `json:"platform_markup_bps"`
			MerchantMarkupBps       int    `json:"merchant_markup_bps"`
			StoreMarkupBps          int    `json:"store_markup_bps"`
			RoundingMode            string `json:"rounding_mode"`
			QuotedPricingAmount     string `json:"quoted_pricing_amount"`
			CalculatedPaymentAmount string `json:"calculated_payment_amount"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	data := envelope.Data
	if !envelope.Success ||
		data.InvoiceNo != adminQuoteReadTestInvoiceNo ||
		data.QuoteNo != "quote_0123456789abcdef" ||
		data.PairConfigVersion != 1 ||
		data.Rate != "7.150000000000000000" ||
		data.SourceName != "binance" ||
		data.MinRateSnapshot != "7.000000000000000000" ||
		data.MaxRateSnapshot != "7.300000000000000000" ||
		data.PlatformMarkupBps != 50 ||
		data.MerchantMarkupBps != 100 ||
		data.StoreMarkupBps != 0 ||
		data.RoundingMode != "CEILING" ||
		data.QuotedPricingAmount != "100.000000000000000000" ||
		data.CalculatedPaymentAmount != "715.000000000000000000" {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

// consumed_at 为空（报价尚未被发票消费）时经 omitempty 从 JSON 中剔除。
func TestAdminQuoteReadHTTPDetailOmitsAbsentConsumedAt(t *testing.T) {
	authorization := adminQuoteReadTestAuthorization(t)
	reader := &adminQuoteReaderFake{single: adminQuoteReadSample()}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminQuoteReadTestHandler(t, reader, principals)

	recorder := httptest.NewRecorder()
	handler.GetQuote(recorder, adminQuoteDetailRequest(adminQuoteReadTestInvoiceNo))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), "consumed_at") {
		t.Fatalf("omitempty field consumed_at present when empty: %s", recorder.Body.String())
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。未知/越权 invoice_no 在
// 仓储层判为 ErrNotFound → 404，避免跨租户枚举。
func TestAdminQuoteReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminQuoteReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminQuoteReadTestAuthorization(t)}}
			handler := newAdminQuoteReadTestHandler(t, reader, principals)

			recorder := httptest.NewRecorder()
			handler.GetQuote(recorder, adminQuoteDetailRequest(adminQuoteReadTestInvoiceNo))

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if reader.calls != 1 {
				t.Fatalf("reader calls=%d want 1", reader.calls)
			}
		})
	}
}

// 传输/路径参数非法时必须先于主体解析和服务层被拒绝。查询参数绝不参与范围计算
// ——详情端点带任何查询串即 400（在触达主体解析与服务层之前）。
func TestAdminQuoteReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	cases := []struct {
		name      string
		method    string
		invoiceNo string
		rawpath   string
		want      int
	}{
		{"wrong method", http.MethodPost, adminQuoteReadTestInvoiceNo, "/api/admin/v1/invoices/" + adminQuoteReadTestInvoiceNo + "/exchange-rate-quote", http.StatusMethodNotAllowed},
		{"invalid invoice_no", http.MethodGet, "not-an-invoice", "/api/admin/v1/invoices/not-an-invoice/exchange-rate-quote", http.StatusBadRequest},
		{"query string on detail", http.MethodGet, adminQuoteReadTestInvoiceNo, "/api/admin/v1/invoices/" + adminQuoteReadTestInvoiceNo + "/exchange-rate-quote?merchant=other", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminQuoteReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminQuoteReadTestAuthorization(t)}}
			handler := newAdminQuoteReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(c.method, c.rawpath, nil)
			request.SetPathValue("invoice_no", c.invoiceNo)
			recorder := httptest.NewRecorder()
			handler.GetQuote(recorder, request)

			if recorder.Code != c.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, c.want, recorder.Body.String())
			}
			if c.want == http.StatusMethodNotAllowed && recorder.Header().Get("Allow") != http.MethodGet {
				t.Fatalf("Allow=%q want GET", recorder.Header().Get("Allow"))
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 构造 fail-closed：nil service / nil principals / 越界超时一律拒绝构造。
func TestNewAdminQuoteReadHTTPHandlerFailClosed(t *testing.T) {
	principals := &adminReadPrincipalProviderFake{}
	reader := &adminQuoteReaderFake{}
	cases := []struct {
		name       string
		reader     AdminQuoteReader
		principals auth.AdminRequestPrincipalProvider
		timeout    time.Duration
	}{
		{"nil reader", nil, principals, time.Second},
		{"nil principals", reader, nil, time.Second},
		{"zero timeout", reader, principals, 0},
		{"below min timeout", reader, principals, time.Millisecond},
		{"above max timeout", reader, principals, time.Hour},
		{"sub-millisecond timeout", reader, principals, time.Second + time.Nanosecond},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			handler, err := NewAdminQuoteReadHTTPHandler(c.reader, c.principals, AdminReadHTTPOptions{OperationTimeout: c.timeout})
			if err == nil || handler != nil {
				t.Fatalf("expected fail-closed construction, got handler=%v err=%v", handler, err)
			}
		})
	}
}
