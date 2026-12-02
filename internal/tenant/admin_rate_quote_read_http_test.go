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

type adminRateQuoteReaderFake struct {
	page        Page[RateQuote]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
	gotFilter   RateQuoteListFilter
}

func (f *adminRateQuoteReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions, filter RateQuoteListFilter) (Page[RateQuote], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	f.gotFilter = filter
	return f.page, f.err
}

func newAdminRateQuoteReadTestHandler(t *testing.T, reader AdminRateQuoteReader, principals auth.AdminRequestPrincipalProvider) *AdminRateQuoteReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminRateQuoteReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct rate quote read handler: %v", err)
	}
	return handler
}

// 只允许输出公共非密字段：绝不出现内部 UUID（id / pricing_currency_id / rate_pair_id
// / payment_chain_asset_id）、原始来源汇率载荷（source_rates）或 merchant 维度。
func assertRateQuoteResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "pricing_currency_id", "rate_pair_id", "payment_chain_asset_id",
		"source_rates", "merchant_id", "merchant_no", "store_id",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminRateQuoteReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	nextCursor := encodeRateQuoteCursor(rateQuoteTestID1)
	reader := &adminRateQuoteReaderFake{page: Page[RateQuote]{
		Items:      []RateQuote{adminRateQuoteReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminRateQuoteReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-quotes?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateQuotes(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertRateQuoteResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				QuoteNo             string `json:"quote_no"`
				PricingCurrencyCode string `json:"pricing_currency_code"`
				PaymentNetwork      string `json:"payment_network"`
				PaymentAssetCode    string `json:"payment_asset_code"`
				Rate                string `json:"rate"`
				RoundingMode        string `json:"rounding_mode"`
				ConsumedAt          string `json:"consumed_at"`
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
	if item.QuoteNo != "QT-2026-0001" || item.PricingCurrencyCode != "USD" ||
		item.PaymentNetwork != "ETHEREUM" || item.PaymentAssetCode != "USDT" ||
		item.Rate != "0.999500000000000000" || item.RoundingMode != "HALF_UP" ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
	// 未消费报价：consumed_at 经 omitempty 应缺席（不序列化为 null 或零值时间）。
	if item.ConsumedAt != "" {
		t.Fatalf("unconsumed quote leaked consumed_at=%q", item.ConsumedAt)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminRateQuoteReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminRateQuoteReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRateQuoteReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-quotes", nil)
			recorder := httptest.NewRecorder()
			handler.ListRateQuotes(recorder, request)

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
func TestAdminRateQuoteReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminRateQuoteReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
	handler := newAdminRateQuoteReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/rate-quotes", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateQuotes(recorder, request)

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

// 未知查询参数须在服务层之前被拒为 400（报价台账列表只接受 limit / cursor 与既定过滤
// 白名单；status / provider 等非白名单参数一律拒）。
func TestAdminRateQuoteReadHTTPListRejectsUnknownQueryParamBeforeService(t *testing.T) {
	for _, query := range []string{"status=ACTIVE", "provider=Coinbase", "foo=bar", "consumed=yes"} {
		t.Run(query, func(t *testing.T) {
			reader := &adminRateQuoteReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRateQuoteReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-quotes?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListRateQuotes(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 合法过滤参数须被传输层解析并原样透传给 reader（时间戳归一到 UTC，consumed 解析为
// 三态 *bool）；过滤只收窄结果、绝不参与授权范围。
func TestAdminRateQuoteReadHTTPListForwardsFilters(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	reader := &adminRateQuoteReaderFake{page: Page[RateQuote]{Items: []RateQuote{adminRateQuoteReadSample()}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminRateQuoteReadTestHandler(t, reader, principals)

	query := "limit=25" +
		"&pricing_currency_code=USD" +
		"&payment_network=ETHEREUM" +
		"&payment_asset_code=USDT" +
		"&source_name=Coinbase" +
		"&created_from=2026-01-01T00:00:00Z" +
		"&created_to=2026-02-01T00:00:00Z" +
		"&consumed=false"
	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-quotes?"+query, nil)
	recorder := httptest.NewRecorder()
	handler.ListRateQuotes(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 {
		t.Fatalf("reader calls=%d want 1", reader.calls)
	}
	got := reader.gotFilter
	if got.PricingCurrencyCode != "USD" || got.PaymentNetwork != "ETHEREUM" ||
		got.PaymentAssetCode != "USDT" || got.SourceName != "Coinbase" {
		t.Fatalf("text filters not forwarded: %#v", got)
	}
	wantFrom := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	if got.CreatedFrom == nil || !got.CreatedFrom.Equal(wantFrom) ||
		got.CreatedTo == nil || !got.CreatedTo.Equal(wantTo) {
		t.Fatalf("time window not forwarded: %#v", got)
	}
	if got.Consumed == nil || *got.Consumed != false {
		t.Fatalf("consumed tri-state not forwarded: %#v", got.Consumed)
	}
}

// 零过滤（仅分页参数）时 reader 收到零值过滤器——与引入过滤前逐字等价。
func TestAdminRateQuoteReadHTTPListForwardsZeroFilterByDefault(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	reader := &adminRateQuoteReaderFake{page: Page[RateQuote]{Items: []RateQuote{adminRateQuoteReadSample()}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminRateQuoteReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-quotes?limit=10", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateQuotes(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 || !reader.gotFilter.IsZero() {
		t.Fatalf("expected single call with zero filter: calls=%d filter=%#v", reader.calls, reader.gotFilter)
	}
}
