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

// adminPaymentIntentReadTestID 是一个规范的公共支付意图引用样例：前缀 pi_ 加 26
// 个 Crockford base32 字符（不含 I/L/O/U）。它是端点暴露的公共标识，绝不含任何
// 内部 UUID。
const adminPaymentIntentReadTestID = "pi_01ARZ3NDEKTSV4RRFFQ69G5FAV"

type adminPaymentIntentReaderFake struct {
	page        Page[PaymentIntent]
	err         error
	calls       int
	gotAuth     *auth.Authorization
	gotListOpts ListOptions
	gotFilter   OrderListFilter
}

func (f *adminPaymentIntentReaderFake) List(_ context.Context, a *auth.Authorization, options ListOptions, filter OrderListFilter) (Page[PaymentIntent], error) {
	f.calls++
	f.gotAuth = a
	f.gotListOpts = options
	f.gotFilter = filter
	return f.page, f.err
}

func newAdminPaymentIntentReadTestHandler(t *testing.T, reader AdminPaymentIntentReader, principals auth.AdminRequestPrincipalProvider) *AdminPaymentIntentReadHTTPHandler {
	t.Helper()
	handler, err := NewAdminPaymentIntentReadHTTPHandler(reader, principals, AdminReadHTTPOptions{OperationTimeout: time.Second})
	if err != nil {
		t.Fatalf("construct payment intent read handler: %v", err)
	}
	return handler
}

// adminPaymentIntentReadTestAuthorization 授予平台范围的 invoice.read（支付意图
// 复用发票读权限，无独立权限）。
func adminPaymentIntentReadTestAuthorization(t *testing.T) *auth.Authorization {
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

func adminPaymentIntentReadSample() PaymentIntent {
	return PaymentIntent{
		PaymentID:              adminPaymentIntentReadTestID,
		MerchantNo:             "m_merchant0001",
		ExternalOrderID:        "order-2026-0001",
		PricingCurrencyCode:    "USD",
		PricingAmount:          "100.00",
		Description:            "seat upgrade",
		InvoiceAttemptCount:    1,
		CurrentInvoiceNo:       "inv_0123456789abcdef",
		CurrentStatus:          "PENDING",
		CurrentFundingOutcome:  "NONE",
		ExpectedPaymentAmount:  "100.120000000000000000",
		ReceivedPaymentAmount:  "0.000000000000000000",
		ConfirmedPaymentAmount: "0.000000000000000000",
		CreatedAt:              time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC),
		UpdatedAt:              time.Date(2026, 1, 2, 3, 5, 0, 0, time.UTC),
	}
}

// 只允许输出公共非密字段：绝不出现任何内部 UUID、请求指纹、回跳地址或 metadata。
// 注意 "id"（含引号）不会误匹配 "payment_id" / "current_invoice_no" 等（其前一个
// 字符是下划线或字母，不是引号）。
func assertPaymentIntentResponseHasNoInternalLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "merchant_id", "store_id", "current_invoice_id",
		"payment_intent_id", "pricing_currency_id", "request_fingerprint",
		"return_url", "metadata",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("response leaked %q: %s", leak, body)
		}
	}
}

func TestAdminPaymentIntentReadHTTPListReturnsCursorPage(t *testing.T) {
	authorization := adminPaymentIntentReadTestAuthorization(t)
	reader := &adminPaymentIntentReaderFake{page: Page[PaymentIntent]{
		Items:      []PaymentIntent{adminPaymentIntentReadSample()},
		NextCursor: adminPaymentIntentReadTestID,
	}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminPaymentIntentReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/payment-intents?limit=25", nil)
	recorder := httptest.NewRecorder()
	handler.ListPaymentIntents(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || reader.gotAuth != authorization || reader.gotListOpts.Limit != 25 {
		t.Fatalf("reader call mismatch: %#v", reader)
	}
	assertPaymentIntentResponseHasNoInternalLeak(t, recorder.Body.String())

	var envelope struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				PaymentID           string `json:"payment_id"`
				MerchantNo          string `json:"merchant_no"`
				CurrentStatus       string `json:"current_status"`
				ExpectedPaymentAmt  string `json:"expected_payment_amount"`
				InvoiceAttemptCount int64  `json:"invoice_attempt_count"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !envelope.Success || len(envelope.Data.Items) != 1 ||
		envelope.Data.Items[0].PaymentID != adminPaymentIntentReadTestID ||
		envelope.Data.Items[0].MerchantNo != "m_merchant0001" ||
		envelope.Data.Items[0].CurrentStatus != "PENDING" ||
		envelope.Data.Items[0].ExpectedPaymentAmt != "100.120000000000000000" ||
		envelope.Data.Items[0].InvoiceAttemptCount != 1 ||
		envelope.Data.NextCursor != adminPaymentIntentReadTestID {
		t.Fatalf("unexpected data: %#v", envelope)
	}
}

// 支付意图尚无发票时 current_* 均为空并被 omitempty 剔除，且空列表页正常返回 200。
func TestAdminPaymentIntentReadHTTPListOmitsAbsentCurrentInvoice(t *testing.T) {
	authorization := adminPaymentIntentReadTestAuthorization(t)
	sample := adminPaymentIntentReadSample()
	sample.CurrentInvoiceNo = ""
	sample.CurrentStatus = ""
	sample.CurrentFundingOutcome = ""
	sample.ExpectedPaymentAmount = ""
	sample.ReceivedPaymentAmount = ""
	sample.ConfirmedPaymentAmount = ""
	sample.Description = ""
	reader := &adminPaymentIntentReaderFake{page: Page[PaymentIntent]{Items: []PaymentIntent{sample}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminPaymentIntentReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/payment-intents", nil)
	recorder := httptest.NewRecorder()
	handler.ListPaymentIntents(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, absent := range []string{
		"current_invoice_no", "current_status", "current_funding_outcome",
		"expected_payment_amount", "received_payment_amount",
		"confirmed_payment_amount", "description",
	} {
		if strings.Contains(body, absent) {
			t.Fatalf("omitempty field %q present when empty: %s", absent, body)
		}
	}
}

// 服务层错误须映射到既有只读错误信封（403/404/400/503）。
func TestAdminPaymentIntentReadHTTPServiceErrorMapping(t *testing.T) {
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
			reader := &adminPaymentIntentReaderFake{err: c.err}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminPaymentIntentReadTestAuthorization(t)}}
			handler := newAdminPaymentIntentReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/payment-intents", nil)
			recorder := httptest.NewRecorder()
			handler.ListPaymentIntents(recorder, request)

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
func TestAdminPaymentIntentReadHTTPRejectsBadRequestsBeforeService(t *testing.T) {
	reader := &adminPaymentIntentReaderFake{}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminPaymentIntentReadTestAuthorization(t)}}
	handler := newAdminPaymentIntentReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodPost, "/api/admin/v1/payment-intents", nil)
	recorder := httptest.NewRecorder()
	handler.ListPaymentIntents(recorder, request)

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

// 仅传分页参数（limit / cursor）时，服务层收到零值 OrderListFilter，端点行为与
// 引入过滤前完全一致。
func TestAdminPaymentIntentReadHTTPListNoFilterPassesZeroFilter(t *testing.T) {
	authorization := adminPaymentIntentReadTestAuthorization(t)
	reader := &adminPaymentIntentReaderFake{page: Page[PaymentIntent]{Items: []PaymentIntent{adminPaymentIntentReadSample()}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminPaymentIntentReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/payment-intents?limit=25&cursor="+adminPaymentIntentReadTestID, nil)
	recorder := httptest.NewRecorder()
	handler.ListPaymentIntents(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 || !reader.gotFilter.IsZero() {
		t.Fatalf("expected one call with zero filter: calls=%d filter=%#v", reader.calls, reader.gotFilter)
	}
	assertPaymentIntentResponseHasNoInternalLeak(t, recorder.Body.String())
}

// status=PAID 被解析并原样传递给服务层（匹配当前发票状态）。
func TestAdminPaymentIntentReadHTTPListStatusFilter(t *testing.T) {
	authorization := adminPaymentIntentReadTestAuthorization(t)
	reader := &adminPaymentIntentReaderFake{page: Page[PaymentIntent]{Items: []PaymentIntent{adminPaymentIntentReadSample()}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminPaymentIntentReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/payment-intents?status=PAID", nil)
	recorder := httptest.NewRecorder()
	handler.ListPaymentIntents(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if reader.calls != 1 ||
		reader.gotFilter.Status != "PAID" ||
		reader.gotFilter.CreatedFrom != nil ||
		reader.gotFilter.CreatedTo != nil {
		t.Fatalf("expected one call with status=PAID filter: calls=%d filter=%#v", reader.calls, reader.gotFilter)
	}
	assertPaymentIntentResponseHasNoInternalLeak(t, recorder.Body.String())
}

// created_from / created_to 被解析为归一到 UTC 的半开区间 [from, to) 传给服务层。
func TestAdminPaymentIntentReadHTTPListCreatedRangeFilter(t *testing.T) {
	authorization := adminPaymentIntentReadTestAuthorization(t)
	reader := &adminPaymentIntentReaderFake{page: Page[PaymentIntent]{Items: []PaymentIntent{adminPaymentIntentReadSample()}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminPaymentIntentReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/payment-intents?created_from=2024-01-01T00:00:00Z&created_to=2024-02-01T00:00:00Z", nil)
	recorder := httptest.NewRecorder()
	handler.ListPaymentIntents(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	filter := reader.gotFilter
	if reader.calls != 1 || filter.CreatedFrom == nil || filter.CreatedTo == nil {
		t.Fatalf("expected one call with non-nil range: calls=%d filter=%#v", reader.calls, filter)
	}
	if filter.CreatedFrom.Location() != time.UTC || filter.CreatedTo.Location() != time.UTC {
		t.Fatalf("range bounds not normalized to UTC: from=%v to=%v", filter.CreatedFrom, filter.CreatedTo)
	}
	if !filter.CreatedFrom.Equal(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)) ||
		!filter.CreatedTo.Equal(time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)) ||
		filter.Status != "" {
		t.Fatalf("unexpected range filter: %#v", filter)
	}
	assertPaymentIntentResponseHasNoInternalLeak(t, recorder.Body.String())
}

// external_order_id 被解析并原样传递给服务层（经其当前发票所属支付意图的商户订单号
// 精确匹配），其余过滤字段保持零值。
func TestAdminPaymentIntentReadHTTPListExternalOrderIDFilter(t *testing.T) {
	authorization := adminPaymentIntentReadTestAuthorization(t)
	reader := &adminPaymentIntentReaderFake{page: Page[PaymentIntent]{Items: []PaymentIntent{adminPaymentIntentReadSample()}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminPaymentIntentReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/payment-intents?external_order_id=ORD-12345", nil)
	recorder := httptest.NewRecorder()
	handler.ListPaymentIntents(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 ||
		reader.gotFilter.ExternalOrderID != "ORD-12345" ||
		reader.gotFilter.Status != "" ||
		reader.gotFilter.CreatedFrom != nil ||
		reader.gotFilter.CreatedTo != nil {
		t.Fatalf("expected one call with external_order_id filter: calls=%d filter=%#v", reader.calls, reader.gotFilter)
	}
	assertPaymentIntentResponseHasNoInternalLeak(t, recorder.Body.String())
}

// funding_outcome=OVERPAID 被解析并原样传递给服务层（经其当前发票的结算结果精确
// 匹配），其余过滤字段保持零值。
func TestAdminPaymentIntentReadHTTPListFundingOutcomeFilter(t *testing.T) {
	authorization := adminPaymentIntentReadTestAuthorization(t)
	reader := &adminPaymentIntentReaderFake{page: Page[PaymentIntent]{Items: []PaymentIntent{adminPaymentIntentReadSample()}}}
	principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
	handler := newAdminPaymentIntentReadTestHandler(t, reader, principals)

	request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/payment-intents?funding_outcome=OVERPAID", nil)
	recorder := httptest.NewRecorder()
	handler.ListPaymentIntents(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if reader.calls != 1 ||
		reader.gotFilter.FundingOutcome != "OVERPAID" ||
		reader.gotFilter.Status != "" ||
		reader.gotFilter.ExternalOrderID != "" ||
		reader.gotFilter.CreatedFrom != nil ||
		reader.gotFilter.CreatedTo != nil {
		t.Fatalf("expected one call with funding_outcome filter: calls=%d filter=%#v", reader.calls, reader.gotFilter)
	}
	assertPaymentIntentResponseHasNoInternalLeak(t, recorder.Body.String())
}

// review_required=true / false 被解析为三态布尔并原样传递给服务层（经其当前发票的
// review_required 精确匹配），其余过滤字段保持零值。
func TestAdminPaymentIntentReadHTTPListReviewRequiredFilter(t *testing.T) {
	cases := []struct {
		name  string
		query string
		want  bool
	}{
		{"true", "review_required=true", true},
		{"false", "review_required=false", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			authorization := adminPaymentIntentReadTestAuthorization(t)
			reader := &adminPaymentIntentReaderFake{page: Page[PaymentIntent]{Items: []PaymentIntent{adminPaymentIntentReadSample()}}}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: authorization}}
			handler := newAdminPaymentIntentReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/payment-intents?"+c.query, nil)
			recorder := httptest.NewRecorder()
			handler.ListPaymentIntents(recorder, request)

			if recorder.Code != http.StatusOK {
				t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
			}
			if reader.calls != 1 ||
				reader.gotFilter.ReviewRequired == nil ||
				*reader.gotFilter.ReviewRequired != c.want ||
				reader.gotFilter.Status != "" ||
				reader.gotFilter.FundingOutcome != "" ||
				reader.gotFilter.ExternalOrderID != "" ||
				reader.gotFilter.CreatedFrom != nil ||
				reader.gotFilter.CreatedTo != nil {
				t.Fatalf("expected one call with review_required=%v filter: calls=%d filter=%#v", c.want, reader.calls, reader.gotFilter)
			}
			assertPaymentIntentResponseHasNoInternalLeak(t, recorder.Body.String())
		})
	}
}

// 非法过滤参数须在服务层之前被拒为 400：非枚举状态、非 RFC3339 时间、反向区间、
// 空 / 超长 / 含首尾空白的商户订单号、非枚举结算结果、非规范三态布尔、未知查询参数。
func TestAdminPaymentIntentReadHTTPListRejectsInvalidFilterBeforeService(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{"invalid status", "status=NOPE"},
		{"invalid time", "created_from=not-a-time"},
		{"inverted range", "created_from=2024-02-01T00:00:00Z&created_to=2024-01-01T00:00:00Z"},
		{"empty external order id", "external_order_id="},
		{"oversized external order id", "external_order_id=" + strings.Repeat("x", 129)},
		{"untrimmed external order id", "external_order_id=%20abc"},
		{"invalid funding outcome", "funding_outcome=NOPE"},
		{"empty funding outcome", "funding_outcome="},
		{"lowercase funding outcome", "funding_outcome=overpaid"},
		{"invalid review required", "review_required=yes"},
		{"empty review required", "review_required="},
		{"uppercase review required", "review_required=TRUE"},
		{"numeric review required", "review_required=1"},
		{"unknown param", "foo=bar"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reader := &adminPaymentIntentReaderFake{}
			principals := &adminReadPrincipalProviderFake{principal: auth.AdminRequestPrincipal{Authorization: adminPaymentIntentReadTestAuthorization(t)}}
			handler := newAdminPaymentIntentReadTestHandler(t, reader, principals)

			request := httptest.NewRequest(http.MethodGet, "/api/admin/v1/payment-intents?"+c.query, nil)
			recorder := httptest.NewRecorder()
			handler.ListPaymentIntents(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, http.StatusBadRequest, recorder.Body.String())
			}
			if reader.calls != 0 || principals.calls != 0 {
				t.Fatalf("reader calls=%d principal calls=%d, want 0/0", reader.calls, principals.calls)
			}
		})
	}
}

// validatePaymentID 精确复刻 internal/paymentintent 的公共资源 ID 形态，既作分页
// 游标校验，也作返回项 payment_id 断言。
func TestValidatePaymentID(t *testing.T) {
	valid := []string{
		adminPaymentIntentReadTestID,
		"pi_" + strings.Repeat("0", 26),
		"pi_" + strings.Repeat("Z", 26),
	}
	for _, value := range valid {
		if !validatePaymentID(value) {
			t.Fatalf("valid payment id rejected: %q", value)
		}
	}
	invalid := []string{
		"",
		"pi_",
		"pi_" + strings.Repeat("0", 25),  // 少一位
		"pi_" + strings.Repeat("0", 27),  // 多一位
		"px_01ARZ3NDEKTSV4RRFFQ69G5FAV",  // 前缀错误
		"pi_01ARZ3NDEKTSV4RRFFQ69G5FAI",  // 含非 Crockford 字符 I
		"pi_01arz3ndektsv4rrffq69g5fav",  // 小写不在字母表内
		"01ARZ3NDEKTSV4RRFFQ69G5FAV",     // 缺前缀
	}
	for _, value := range invalid {
		if validatePaymentID(value) {
			t.Fatalf("invalid payment id accepted: %q", value)
		}
	}
}
