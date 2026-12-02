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

type adminRatePairReaderFake struct {
	page        Page[RatePair]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminRatePairReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[RatePair], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

func newAdminRatePairReadTestHandler(t *testing.T, reader AdminRatePairReader, principals auth.AdminRequestPrincipalProvider) *AdminRatePairReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminRatePairReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct rate pair read handler: %v", err)
	}
	return handler
}

// adminRatePairReadSample 返回一个通过 validRatePair 的样例汇率对配置。
func adminRatePairReadSample() RatePair {
	return RatePair{
		PricingCurrencyCode:      "USD",
		PaymentNetwork:           "ETHEREUM",
		PaymentChainID:           "eip155:1",
		PaymentAssetCode:         "USDT",
		Direction:                "PRICING_UNITS_PER_PAYMENT_UNIT",
		MinRate:                  "0.980000000000000000",
		MaxRate:                  "1.020000000000000000",
		MaxQuoteAgeSeconds:       120,
		MinSourceCount:           2,
		MaxSourceDeviationBps:    50,
		MaxTotalMarkupBps:        250,
		QuoteCommitMarginSeconds: 15,
		Status:                   "ACTIVE",
		ConfigVersion:            1,
		CreatedAt:                time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:                time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现内部 UUID（id / pricing_currency_id /
// payment_chain_asset_id）或最后修改者（updated_by）。
func assertRatePairResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "pricing_currency_id", "payment_chain_asset_id",
		"updated_by", "merchant_id", "metadata",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminRatePairReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	nextCursor := encodeRatePairCursor(ratePairTestID2)
	reader := &adminRatePairReaderFake{page: Page[RatePair]{
		Items:      []RatePair{adminRatePairReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminRatePairReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-pairs?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListRatePairs(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertRatePairResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				PricingCurrencyCode      string `json:"pricing_currency_code"`
				PaymentNetwork           string `json:"payment_network"`
				PaymentChainID           string `json:"payment_chain_id"`
				PaymentAssetCode         string `json:"payment_asset_code"`
				Direction                string `json:"direction"`
				MinRate                  string `json:"min_rate"`
				MaxRate                  string `json:"max_rate"`
				MaxQuoteAgeSeconds       int    `json:"max_quote_age_seconds"`
				MinSourceCount           int    `json:"min_source_count"`
				MaxSourceDeviationBps    int    `json:"max_source_deviation_bps"`
				MaxTotalMarkupBps        int    `json:"max_total_markup_bps"`
				QuoteCommitMarginSeconds int    `json:"quote_commit_margin_seconds"`
				Status                   string `json:"status"`
				ConfigVersion            int    `json:"config_version"`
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
	if item.PricingCurrencyCode != "USD" || item.PaymentNetwork != "ETHEREUM" ||
		item.PaymentChainID != "eip155:1" || item.PaymentAssetCode != "USDT" ||
		item.Direction != "PRICING_UNITS_PER_PAYMENT_UNIT" ||
		item.MinRate != "0.980000000000000000" ||
		item.MaxRate != "1.020000000000000000" ||
		item.MaxQuoteAgeSeconds != 120 || item.MinSourceCount != 2 ||
		item.MaxSourceDeviationBps != 50 || item.MaxTotalMarkupBps != 250 ||
		item.QuoteCommitMarginSeconds != 15 ||
		item.Status != "ACTIVE" || item.ConfigVersion != 1 ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminRatePairReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminRatePairReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRatePairReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-pairs", nil)
			recorder := httptest.NewRecorder()
			handler.ListRatePairs(recorder, request)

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
func TestAdminRatePairReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminRatePairReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
	handler := newAdminRatePairReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/rate-pairs", nil)
	recorder := httptest.NewRecorder()
	handler.ListRatePairs(recorder, request)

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

// 未知查询参数须在服务层之前被拒为 400（汇率对列表只接受 limit / cursor）。
func TestAdminRatePairReadHTTPListRejectsUnknownQueryParamBeforeService(t *testing.T) {
	for _, query := range []string{"status=ACTIVE", "pricing_currency_code=USD", "foo=bar"} {
		t.Run(query, func(t *testing.T) {
			reader := &adminRatePairReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRatePairReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-pairs?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListRatePairs(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}
