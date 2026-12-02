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

type adminRateProviderPairReaderFake struct {
	page        Page[RateProviderPairConfig]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
}

func (f *adminRateProviderPairReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions) (Page[RateProviderPairConfig], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	return f.page, f.err
}

func newAdminRateProviderPairReadTestHandler(t *testing.T, reader AdminRateProviderPairReader, principals auth.AdminRequestPrincipalProvider) *AdminRateProviderPairReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminRateProviderPairReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct rate provider pair read handler: %v", err)
	}
	return handler
}

// adminRateProviderPairReadSample 返回一个通过 validRateProviderPairConfig 的样例
// "受信来源 × 汇率对"配置。
func adminRateProviderPairReadSample() RateProviderPairConfig {
	return RateProviderPairConfig{
		ProviderCode:             "COINBASE",
		PricingCurrencyCode:      "USD",
		PaymentNetwork:           "ETHEREUM",
		PaymentChainID:           "eip155:1",
		PaymentAssetCode:         "USDT",
		SourceName:               "COINBASE_SPOT",
		PollIntervalSeconds:      10,
		MaxObservationAgeSeconds: 120,
		MaxFutureSkewSeconds:     30,
		MaxValiditySeconds:       300,
		FailureThreshold:         3,
		BaseBackoffSeconds:       5,
		MaxBackoffSeconds:        300,
		FixedRate:                "",
		Status:                   "ACTIVE",
		StatusReasonCode:         "",
		ConfigVersion:            1,
		ProviderConfigVersion:    1,
		EndpointConfigVersion:    1,
		RatePairConfigVersion:    1,
		CreatedAt:                time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:                time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
		StatusChangedAt:          time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现内部 UUID（id / provider_id / provider_endpoint_id /
// rate_pair_id）、自由 public_metadata，或任何 merchant 维度标识。
func assertRateProviderPairResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "provider_id", "provider_endpoint_id", "rate_pair_id",
		"public_metadata", "metadata", "merchant_id", "merchant_no", "store_id",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminRateProviderPairReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminCurrencyReadTestAuthorization(t)
	nextCursor := encodeRateProviderPairCursor(rateProviderPairTestID2)
	reader := &adminRateProviderPairReaderFake{page: Page[RateProviderPairConfig]{
		Items:      []RateProviderPairConfig{adminRateProviderPairReadSample()},
		NextCursor: nextCursor,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminRateProviderPairReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-pair-configs?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateProviderPairConfigs(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertRateProviderPairResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				ProviderCode             string `json:"provider_code"`
				PricingCurrencyCode      string `json:"pricing_currency_code"`
				PaymentNetwork           string `json:"payment_network"`
				PaymentChainID           string `json:"payment_chain_id"`
				PaymentAssetCode         string `json:"payment_asset_code"`
				SourceName               string `json:"source_name"`
				PollIntervalSeconds      int    `json:"poll_interval_seconds"`
				MaxObservationAgeSeconds int    `json:"max_observation_age_seconds"`
				MaxFutureSkewSeconds     int    `json:"max_future_skew_seconds"`
				MaxValiditySeconds       int    `json:"max_validity_seconds"`
				FailureThreshold         int    `json:"failure_threshold"`
				BaseBackoffSeconds       int    `json:"base_backoff_seconds"`
				MaxBackoffSeconds        int    `json:"max_backoff_seconds"`
				Status                   string `json:"status"`
				ConfigVersion            int    `json:"config_version"`
				ProviderConfigVersion    int    `json:"provider_config_version"`
				EndpointConfigVersion    int    `json:"endpoint_config_version"`
				RatePairConfigVersion    int    `json:"rate_pair_config_version"`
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
	if item.ProviderCode != "COINBASE" || item.PricingCurrencyCode != "USD" ||
		item.PaymentNetwork != "ETHEREUM" || item.PaymentChainID != "eip155:1" ||
		item.PaymentAssetCode != "USDT" || item.SourceName != "COINBASE_SPOT" ||
		item.PollIntervalSeconds != 10 || item.MaxObservationAgeSeconds != 120 ||
		item.MaxFutureSkewSeconds != 30 || item.MaxValiditySeconds != 300 ||
		item.FailureThreshold != 3 || item.BaseBackoffSeconds != 5 ||
		item.MaxBackoffSeconds != 300 || item.Status != "ACTIVE" ||
		item.ConfigVersion != 1 || item.ProviderConfigVersion != 1 ||
		item.EndpointConfigVersion != 1 || item.RatePairConfigVersion != 1 ||
		envelope.Data.NextCursor != nextCursor {
		t.Fatalf("unexpected item: %#v cursor=%q", item, envelope.Data.NextCursor)
	}
}

// fixed_rate 与 status_reason_code 为空时须 omitempty，绝不出现在响应体中。
func TestAdminRateProviderPairReadHTTPOmitsEmptyOptionalFields(t *testing.T) {
	reader := &adminRateProviderPairReaderFake{page: Page[RateProviderPairConfig]{
		Items: []RateProviderPairConfig{adminRateProviderPairReadSample()},
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
	handler := newAdminRateProviderPairReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-pair-configs", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateProviderPairConfigs(recorder, request)

	body := recorder.Body.String()
	if strings.Contains(body, "fixed_rate") {
		t.Fatalf("empty fixed_rate not omitted: %s", body)
	}
	if strings.Contains(body, "status_reason_code") {
		t.Fatalf("empty status_reason_code not omitted: %s", body)
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminRateProviderPairReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminRateProviderPairReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRateProviderPairReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-pair-configs", nil)
			recorder := httptest.NewRecorder()
			handler.ListRateProviderPairConfigs(recorder, request)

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
func TestAdminRateProviderPairReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminRateProviderPairReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
	handler := newAdminRateProviderPairReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/rate-provider-pair-configs", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateProviderPairConfigs(recorder, request)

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

// 未知查询参数须在服务层之前被拒为 400（配置列表只接受 limit / cursor）。
func TestAdminRateProviderPairReadHTTPListRejectsUnknownQueryParamBeforeService(t *testing.T) {
	for _, query := range []string{"status=ACTIVE", "provider_code=COINBASE", "foo=bar"} {
		t.Run(query, func(t *testing.T) {
			reader := &adminRateProviderPairReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminCurrencyReadTestAuthorization(t)}}
			handler := newAdminRateProviderPairReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-pair-configs?"+query, nil)
			recorder := httptest.NewRecorder()
			handler.ListRateProviderPairConfigs(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// 端到端 fail-closed：把真实服务（背后接 fake 仓储）接入 HTTP 处理器，并以 merchant
// 范围的 setting.read 主体发起请求；服务层的平台范围断言须返回 ErrForbidden → 403，
// 且绝不触达仓储（PlatformAllowed fail-closed 覆盖到 HTTP 边界）。
func TestAdminRateProviderPairReadHTTPMerchantScopeForbidden(t *testing.T) {
	repository := &rateProviderPairRepositoryFake{rows: []rateProviderPairRow{rateProviderPairTestRow(t, rateProviderPairTestID1)}}
	service := newAdminRateProviderPairTestService(t, repository)
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: currencyMerchantScopedAuthorization(t)}}
	handler := newAdminRateProviderPairReadTestHandler(t, service, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/rate-provider-pair-configs", nil)
	recorder := httptest.NewRecorder()
	handler.ListRateProviderPairConfigs(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status=%d want=403 body=%q", recorder.Code, recorder.Body.String())
	}
	if repository.listCalls != 0 {
		t.Fatalf("repository touched on merchant-scoped authorization: calls=%d", repository.listCalls)
	}
}
