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

const adminPaymentIntentExportPath = "/api/admin/v1/payment-intents/export"

// adminPaymentIntentExporterFake 是流式导出处理器的边界替身：按序对每个配置项调用
// emit，然后返回配置的 err。三种模式合一：
//   - items 空 + err!=nil：产出第一行前失败（映射为 HTTP 错误码）；
//   - items 非空 + err==nil：正常流式；
//   - items 非空 + err!=nil：流式中途失败（处理器应中断连接）。
type adminPaymentIntentExporterFake struct {
	items     []PaymentIntent
	err       error
	calls     int
	gotAuth   *auth.Authorization
	gotFilter OrderListFilter
}

func (fake *adminPaymentIntentExporterFake) Export(
	_ context.Context,
	authorization *auth.Authorization,
	filter OrderListFilter,
	emit func(PaymentIntent) error,
) error {
	fake.calls++
	fake.gotAuth = authorization
	fake.gotFilter = filter
	for index := range fake.items {
		if err := emit(fake.items[index]); err != nil {
			return err
		}
	}
	return fake.err
}

// paymentIntentExportRepositoryFake 永远返回一个“满批”的、payment_id 严格升序的有效
// 支付意图（除非配置了 err），从不耗尽——用于验证服务层硬上界（cap）能在无界数据源
// 上干净停止。它记录每次收到的 after 以核对 keyset 严格前进。
type paymentIntentExportRepositoryFake struct {
	sample   PaymentIntent
	err      error
	calls    int
	counter  int
	gotAfter []string
}

func (fake *paymentIntentExportRepositoryFake) ExportPaymentIntentBatch(
	_ context.Context,
	_ AuthorizationScope,
	after string,
	batchSize int,
	_ OrderListFilter,
) ([]PaymentIntent, error) {
	fake.calls++
	fake.gotAfter = append(fake.gotAfter, after)
	if fake.err != nil {
		return nil, fake.err
	}
	items := make([]PaymentIntent, batchSize)
	for index := range items {
		item := fake.sample
		item.PaymentID = exportTestPaymentID(fake.counter)
		fake.counter++
		items[index] = item
	}
	return items, nil
}

// exportTestPaymentID 将一个单调递增序号编码为合法且按字典序严格升序的公共支付意图
// 引用：pi_ 前缀 + 26 位定宽、左填 '0' 的 Crockford base32（不含 I/L/O/U）。定宽 +
// 左填最低位字符 '0' 保证序号升序 ⇒ 字符串升序，从而满足仓储 keyset 语义。
func exportTestPaymentID(sequence int) string {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var suffix [26]byte
	for index := range suffix {
		suffix[index] = '0'
	}
	value := sequence
	position := len(suffix) - 1
	for value > 0 && position >= 0 {
		suffix[position] = alphabet[value%len(alphabet)]
		value /= len(alphabet)
		position--
	}
	return "pi_" + string(suffix[:])
}

func newAdminPaymentIntentExportTestHandler(
	t *testing.T,
	exporter AdminPaymentIntentExporter,
	principals auth.AdminRequestPrincipalProvider,
) *AdminPaymentIntentExportHTTPHandler {
	t.Helper()
	handler, err := NewAdminPaymentIntentExportHTTPHandler(
		exporter,
		principals,
		AdminReadHTTPOptions{OperationTimeout: time.Second},
	)
	if err != nil {
		t.Fatalf("construct payment intent export handler: %v", err)
	}
	return handler
}

// splitNDJSONLines 拆出非空 NDJSON 行（尾部换行产生的空串被剔除）。
func splitNDJSONLines(body string) []string {
	lines := make([]string, 0)
	for _, line := range strings.Split(body, "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// 任务要求：导出响应体绝不包含以下任一子串。含既有只读白名单，另加裸 fingerprint /
// raw_payload。
func assertPaymentIntentExportHasNoLeak(t *testing.T, body string) {
	t.Helper()
	for _, leak := range []string{
		"\"id\"", "merchant_id", "store_id", "current_invoice_id",
		"fingerprint", "raw_payload", "metadata", "return_url",
		"pricing_currency_id", "payment_intent_id",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("export leaked %q: %s", leak, body)
		}
	}
}

func TestAdminPaymentIntentExportHTTPStreamsNDJSON(t *testing.T) {
	authorization := adminPaymentIntentReadTestAuthorization(t)
	first := adminPaymentIntentReadSample()
	first.PaymentID = exportTestPaymentID(1)
	second := adminPaymentIntentReadSample()
	second.PaymentID = exportTestPaymentID(2)
	third := adminPaymentIntentReadSample()
	third.PaymentID = exportTestPaymentID(3)
	exporter := &adminPaymentIntentExporterFake{
		items: []PaymentIntent{first, second, third},
	}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: authorization},
	}
	handler := newAdminPaymentIntentExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminPaymentIntentExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportPaymentIntents(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/x-ndjson; charset=utf-8" {
		t.Fatalf("Content-Type=%q want application/x-ndjson; charset=utf-8", got)
	}
	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q want nosniff", got)
	}
	if exporter.calls != 1 || exporter.gotAuth != authorization {
		t.Fatalf("exporter call mismatch: %#v", exporter)
	}

	body := recorder.Body.String()
	assertPaymentIntentExportHasNoLeak(t, body)
	lines := splitNDJSONLines(body)
	if len(lines) != 3 {
		t.Fatalf("want 3 NDJSON lines, got %d: %q", len(lines), body)
	}
	wantIDs := []string{first.PaymentID, second.PaymentID, third.PaymentID}
	for index, line := range lines {
		var intent struct {
			PaymentID           string `json:"payment_id"`
			MerchantNo          string `json:"merchant_no"`
			CurrentStatus       string `json:"current_status"`
			ExpectedPaymentAmt  string `json:"expected_payment_amount"`
			InvoiceAttemptCount int64  `json:"invoice_attempt_count"`
		}
		if err := json.Unmarshal([]byte(line), &intent); err != nil {
			t.Fatalf("line %d not valid JSON: %v (%q)", index, err, line)
		}
		if intent.PaymentID != wantIDs[index] ||
			intent.MerchantNo != "m_merchant0001" ||
			intent.CurrentStatus != "PENDING" ||
			intent.ExpectedPaymentAmt != "100.120000000000000000" ||
			intent.InvoiceAttemptCount != 1 {
			t.Fatalf("line %d unexpected: %#v", index, intent)
		}
	}
}

// 授权范围只从主体授权快照推导：合法的过滤参数只被消费为收窄结果的过滤（不改变
// 授权），导出器收到的仍是主体解析出的同一个 Authorization；而企图放大范围的未知
// 查询参数在白名单下直接被拒（400，导出器从不运行），绝无静默放大范围的可能。
func TestAdminPaymentIntentExportHTTPScopeNotFromQuery(t *testing.T) {
	authorization := adminPaymentIntentReadTestAuthorization(t)
	sample := adminPaymentIntentReadSample()
	exporter := &adminPaymentIntentExporterFake{items: []PaymentIntent{sample}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: authorization},
	}
	handler := newAdminPaymentIntentExportTestHandler(t, exporter, principals)

	// 合法过滤参数：请求成功，但授权范围仍来自主体快照（过滤只收窄结果）。
	request := httptest.NewRequest(
		http.MethodGet,
		adminPaymentIntentExportPath+"?status=PAID",
		nil,
	)
	recorder := httptest.NewRecorder()
	handler.ExportPaymentIntents(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if exporter.calls != 1 {
		t.Fatalf("exporter calls=%d want 1", exporter.calls)
	}
	if exporter.gotAuth != authorization {
		t.Fatalf("exporter received a different authorization than the principal snapshot; query influenced scope")
	}
	if exporter.gotFilter.Status != "PAID" {
		t.Fatalf("filter.Status=%q want PAID (query consumed as filter, not scope)", exporter.gotFilter.Status)
	}
	lines := splitNDJSONLines(recorder.Body.String())
	if len(lines) != 1 {
		t.Fatalf("want 1 line, got %d", len(lines))
	}

	// 企图放大范围的未知查询参数：白名单直接拒 400，导出器从不运行。
	widenExporter := &adminPaymentIntentExporterFake{items: []PaymentIntent{sample}}
	widenHandler := newAdminPaymentIntentExportTestHandler(t, widenExporter, principals)
	widenRequest := httptest.NewRequest(
		http.MethodGet,
		adminPaymentIntentExportPath+"?merchant_no=m_evil&platform=true&scope=platform",
		nil,
	)
	widenRecorder := httptest.NewRecorder()
	widenHandler.ExportPaymentIntents(widenRecorder, widenRequest)

	if widenRecorder.Code != http.StatusBadRequest {
		t.Fatalf("scope-widening params: status=%d want 400 body=%q", widenRecorder.Code, widenRecorder.Body.String())
	}
	if widenExporter.calls != 0 {
		t.Fatalf("scope-widening params: exporter calls=%d want 0", widenExporter.calls)
	}
}

// 合法过滤参数经 HTTP 层白名单解析后原样传入导出器（只收窄结果，绝不参与范围计算）：
//   - 无参数 ⇒ 零值 OrderListFilter（IsZero）；
//   - status=PAID ⇒ 状态过滤；
//   - created_from/created_to ⇒ 归一到 UTC 的半开区间边界。
// 每种情形均正常流式并返回 200。
func TestAdminPaymentIntentExportHTTPAppliesFilter(t *testing.T) {
	from := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)
	reviewTrue := true
	reviewFalse := false
	cases := []struct {
		name       string
		query      string
		wantFilter OrderListFilter
	}{
		{"no filter", "", OrderListFilter{}},
		{"status", "?status=PAID", OrderListFilter{Status: "PAID"}},
		{
			"created range",
			"?created_from=2024-01-01T00:00:00Z&created_to=2024-02-01T00:00:00Z",
			OrderListFilter{CreatedFrom: &from, CreatedTo: &to},
		},
		{"external order id", "?external_order_id=ORD-12345", OrderListFilter{ExternalOrderID: "ORD-12345"}},
		{"funding outcome", "?funding_outcome=OVERPAID", OrderListFilter{FundingOutcome: "OVERPAID"}},
		{"review required true", "?review_required=true", OrderListFilter{ReviewRequired: &reviewTrue}},
		{"review required false", "?review_required=false", OrderListFilter{ReviewRequired: &reviewFalse}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			authorization := adminPaymentIntentReadTestAuthorization(t)
			sample := adminPaymentIntentReadSample()
			exporter := &adminPaymentIntentExporterFake{items: []PaymentIntent{sample}}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{Authorization: authorization},
			}
			handler := newAdminPaymentIntentExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(
				http.MethodGet,
				adminPaymentIntentExportPath+testCase.query,
				nil,
			)
			recorder := httptest.NewRecorder()
			handler.ExportPaymentIntents(recorder, request)

			if recorder.Code != http.StatusOK {
				t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
			}
			if exporter.calls != 1 {
				t.Fatalf("exporter calls=%d want 1", exporter.calls)
			}
			if testCase.wantFilter.IsZero() && !exporter.gotFilter.IsZero() {
				t.Fatalf("want zero filter, got %#v", exporter.gotFilter)
			}
			assertOrderListFilterEqual(t, exporter.gotFilter, testCase.wantFilter)
			if len(splitNDJSONLines(recorder.Body.String())) != 1 {
				t.Fatalf("want 1 NDJSON line, got %q", recorder.Body.String())
			}
		})
	}
}

// 非法过滤参数（越界状态 / 非 RFC3339 时间 / 逆序区间）以及导出端点不支持的未知查询
// 参数（无 limit/cursor 分页参数），一律在写出任何流式字节之前拒为 400，且导出器绝不
// 被调用——杜绝把拼写错误的过滤条件静默当作"导出全量"执行。
func TestAdminPaymentIntentExportHTTPRejectsInvalidFilter(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{"invalid status", "?status=NOPE"},
		{"invalid time", "?created_from=not-a-time"},
		{
			"inverted range",
			"?created_from=2024-02-01T00:00:00Z&created_to=2024-01-01T00:00:00Z",
		},
		{"empty external order id", "?external_order_id="},
		{"oversized external order id", "?external_order_id=" + strings.Repeat("x", 129)},
		{"untrimmed external order id", "?external_order_id=%20abc"},
		{"invalid funding outcome", "?funding_outcome=NOPE"},
		{"empty funding outcome", "?funding_outcome="},
		{"lowercase funding outcome", "?funding_outcome=overpaid"},
		{"invalid review required", "?review_required=yes"},
		{"empty review required", "?review_required="},
		{"uppercase review required", "?review_required=TRUE"},
		{"numeric review required", "?review_required=1"},
		{"unknown limit param", "?limit=5"},
		{"unknown foo param", "?foo=bar"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			exporter := &adminPaymentIntentExporterFake{
				items: []PaymentIntent{adminPaymentIntentReadSample()},
			}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{
					Authorization: adminPaymentIntentReadTestAuthorization(t),
				},
			}
			handler := newAdminPaymentIntentExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(
				http.MethodGet,
				adminPaymentIntentExportPath+testCase.query,
				nil,
			)
			recorder := httptest.NewRecorder()
			handler.ExportPaymentIntents(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%q", recorder.Code, recorder.Body.String())
			}
			// 400 在任何流式字节之前发生：导出器从未被调用，故无 NDJSON 数据行泄漏。
			if exporter.calls != 0 {
				t.Fatalf("exporter calls=%d want 0 (invalid filter must reject pre-stream)", exporter.calls)
			}
			assertPaymentIntentExportHasNoLeak(t, recorder.Body.String())
		})
	}
}

// assertOrderListFilterEqual 断言两个 OrderListFilter 在 Status、商户订单号、结算结果、
// review_required 三态布尔与两个时间边界上相等。
func assertOrderListFilterEqual(t *testing.T, got, want OrderListFilter) {
	t.Helper()
	if got.Status != want.Status {
		t.Fatalf("filter.Status=%q want %q", got.Status, want.Status)
	}
	if got.ExternalOrderID != want.ExternalOrderID {
		t.Fatalf("filter.ExternalOrderID=%q want %q", got.ExternalOrderID, want.ExternalOrderID)
	}
	if got.FundingOutcome != want.FundingOutcome {
		t.Fatalf("filter.FundingOutcome=%q want %q", got.FundingOutcome, want.FundingOutcome)
	}
	assertBoolPtrEqual(t, "ReviewRequired", got.ReviewRequired, want.ReviewRequired)
	assertTimePtrEqualUTC(t, "CreatedFrom", got.CreatedFrom, want.CreatedFrom)
	assertTimePtrEqualUTC(t, "CreatedTo", got.CreatedTo, want.CreatedTo)
}

// assertBoolPtrEqual 断言两个 *bool 的 nil 性一致；非 nil 时其值须相等。
func assertBoolPtrEqual(t *testing.T, name string, got, want *bool) {
	t.Helper()
	if (got == nil) != (want == nil) {
		t.Fatalf("%s nil mismatch: got=%v want=%v", name, got, want)
	}
	if got == nil {
		return
	}
	if *got != *want {
		t.Fatalf("%s=%v want %v", name, *got, *want)
	}
}

// assertTimePtrEqualUTC 断言两个 *time.Time 的 nil 性一致；非 nil 时须归一到 UTC 且相等。
func assertTimePtrEqualUTC(t *testing.T, name string, got, want *time.Time) {
	t.Helper()
	if (got == nil) != (want == nil) {
		t.Fatalf("%s nil mismatch: got=%v want=%v", name, got, want)
	}
	if got == nil {
		return
	}
	if got.Location() != time.UTC {
		t.Fatalf("%s not normalized to UTC: %v", name, got)
	}
	if !got.Equal(*want) {
		t.Fatalf("%s=%v want %v", name, got, want)
	}
}

// 硬上界（cap）：用永不耗尽的满批仓储 + 较小的 maxRows，经真实服务驱动，断言导出在
// cap 处干净停止，输出行数恰等于 cap，且仓储调用次数有界、keyset 严格前进。
func TestAdminPaymentIntentExportHTTPStopsAtCap(t *testing.T) {
	const testBatchSize = 4
	const testMaxRows = 10

	authorization := adminPaymentIntentReadTestAuthorization(t)
	repository := &paymentIntentExportRepositoryFake{sample: adminPaymentIntentReadSample()}
	service, err := newAdminPaymentIntentExportService(
		repository,
		testBatchSize,
		testMaxRows,
	)
	if err != nil {
		t.Fatalf("construct export service: %v", err)
	}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: authorization},
	}
	handler := newAdminPaymentIntentExportTestHandler(t, service, principals)

	request := httptest.NewRequest(http.MethodGet, adminPaymentIntentExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportPaymentIntents(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	assertPaymentIntentExportHasNoLeak(t, body)
	lines := splitNDJSONLines(body)
	if len(lines) != testMaxRows {
		t.Fatalf("cap not enforced: got %d lines want %d", len(lines), testMaxRows)
	}
	// 4 + 4 + 2 = 10 ⇒ 恰 3 次仓储调用，无第 4 次。
	if repository.calls != 3 {
		t.Fatalf("repository calls=%d want 3 (bounded)", repository.calls)
	}
	if len(repository.gotAfter) == 0 || repository.gotAfter[0] != "" {
		t.Fatalf("first batch must use empty cursor, got %#v", repository.gotAfter)
	}
	for index := 1; index < len(repository.gotAfter); index++ {
		if repository.gotAfter[index] <= repository.gotAfter[index-1] {
			t.Fatalf("keyset cursor did not strictly advance: %#v", repository.gotAfter)
		}
	}
}

// 服务层错误须在产出第一行之前映射到既有只读错误信封（400/403/404/503）。
func TestAdminPaymentIntentExportHTTPServiceErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"invalid", ErrInvalidRequest, http.StatusBadRequest},
		{"forbidden", ErrForbidden, http.StatusForbidden},
		{"not found", ErrNotFound, http.StatusNotFound},
		{"unavailable", ErrUnavailable, http.StatusServiceUnavailable},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			exporter := &adminPaymentIntentExporterFake{err: testCase.err}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{
					Authorization: adminPaymentIntentReadTestAuthorization(t),
				},
			}
			handler := newAdminPaymentIntentExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(http.MethodGet, adminPaymentIntentExportPath, nil)
			recorder := httptest.NewRecorder()
			handler.ExportPaymentIntents(recorder, request)

			if recorder.Code != testCase.want {
				t.Fatalf("status=%d want=%d body=%q", recorder.Code, testCase.want, recorder.Body.String())
			}
			if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control=%q want no-store", got)
			}
			if exporter.calls != 1 {
				t.Fatalf("exporter calls=%d want 1", exporter.calls)
			}
		})
	}
}

// 未授权（403）：导出器返回 ErrForbidden、未产出任何行 ⇒ 403，无泄漏。
func TestAdminPaymentIntentExportHTTPForbidden(t *testing.T) {
	exporter := &adminPaymentIntentExporterFake{err: ErrForbidden}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: adminPaymentIntentReadTestAuthorization(t),
		},
	}
	handler := newAdminPaymentIntentExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminPaymentIntentExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportPaymentIntents(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status=%d want 403 body=%q", recorder.Code, recorder.Body.String())
	}
	assertPaymentIntentExportHasNoLeak(t, recorder.Body.String())
}

// 依赖不可用（503）：主体解析失败 ⇒ 503，且导出器从未被调用。
func TestAdminPaymentIntentExportHTTPDependencyUnavailable(t *testing.T) {
	exporter := &adminPaymentIntentExporterFake{items: []PaymentIntent{adminPaymentIntentReadSample()}}
	principals := &adminReadPrincipalProviderFake{err: context.DeadlineExceeded}
	handler := newAdminPaymentIntentExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminPaymentIntentExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportPaymentIntents(recorder, request)

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d want 503 body=%q", recorder.Code, recorder.Body.String())
	}
	if exporter.calls != 0 {
		t.Fatalf("exporter calls=%d want 0 (must not run when principal unresolved)", exporter.calls)
	}
}

// 非 GET 在主体解析与服务层之前即被拒（405 + Allow: GET）。
func TestAdminPaymentIntentExportHTTPRejectsNonGET(t *testing.T) {
	exporter := &adminPaymentIntentExporterFake{items: []PaymentIntent{adminPaymentIntentReadSample()}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: adminPaymentIntentReadTestAuthorization(t),
		},
	}
	handler := newAdminPaymentIntentExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodPost, adminPaymentIntentExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportPaymentIntents(recorder, request)

	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d want 405 body=%q", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("Allow=%q want GET", recorder.Header().Get("Allow"))
	}
	if exporter.calls != 0 || principals.calls != 0 {
		t.Fatalf("exporter calls=%d principal calls=%d, want 0/0", exporter.calls, principals.calls)
	}
}

// 已发出响应头后中途出错：处理器以 panic(http.ErrAbortHandler) 中断连接，绝不写出
// 误导性的“完整 200”尾部。此时 200 与首行 NDJSON 已发出。
func TestAdminPaymentIntentExportHTTPMidStreamErrorAborts(t *testing.T) {
	authorization := adminPaymentIntentReadTestAuthorization(t)
	sample := adminPaymentIntentReadSample()
	exporter := &adminPaymentIntentExporterFake{
		items: []PaymentIntent{sample},
		err:   ErrUnavailable,
	}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: authorization},
	}
	handler := newAdminPaymentIntentExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminPaymentIntentExportPath, nil)
	recorder := httptest.NewRecorder()

	defer func() {
		recovered := recover()
		if recovered != http.ErrAbortHandler {
			t.Fatalf("want panic http.ErrAbortHandler, got %v", recovered)
		}
		if recorder.Code != http.StatusOK {
			t.Fatalf("status=%d want 200 (headers already sent before abort)", recorder.Code)
		}
		if !strings.Contains(recorder.Body.String(), sample.PaymentID) {
			t.Fatalf("first streamed line missing before abort: %q", recorder.Body.String())
		}
	}()
	handler.ExportPaymentIntents(recorder, request)
	t.Fatalf("expected ExportPaymentIntents to panic with http.ErrAbortHandler")
}

// 零授权行 + 无错误：以格式良好的空 NDJSON 200 收尾。
func TestAdminPaymentIntentExportHTTPZeroRowsIsEmpty200(t *testing.T) {
	exporter := &adminPaymentIntentExporterFake{}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: adminPaymentIntentReadTestAuthorization(t),
		},
	}
	handler := newAdminPaymentIntentExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminPaymentIntentExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportPaymentIntents(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d want 200 body=%q", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/x-ndjson; charset=utf-8" {
		t.Fatalf("Content-Type=%q want ndjson", got)
	}
	if len(splitNDJSONLines(recorder.Body.String())) != 0 {
		t.Fatalf("want empty body, got %q", recorder.Body.String())
	}
}

// 构造 fail-closed：nil 依赖、越界超时均拒绝。
func TestNewAdminPaymentIntentExportHTTPHandlerRejectsInvalidConfig(t *testing.T) {
	principals := &adminReadPrincipalProviderFake{}
	exporter := &adminPaymentIntentExporterFake{}
	cases := []struct {
		name     string
		exporter AdminPaymentIntentExporter
		provider auth.AdminRequestPrincipalProvider
		timeout  time.Duration
	}{
		{"nil exporter", nil, principals, time.Second},
		{"nil principals", exporter, nil, time.Second},
		{"below minimum", exporter, principals, time.Millisecond},
		{"above maximum", exporter, principals, time.Hour},
		{"sub-millisecond", exporter, principals, time.Second + time.Nanosecond},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := NewAdminPaymentIntentExportHTTPHandler(
				testCase.exporter,
				testCase.provider,
				AdminReadHTTPOptions{OperationTimeout: testCase.timeout},
			)
			if err == nil {
				t.Fatalf("expected construction to fail")
			}
		})
	}
}

// 服务层：无 invoice.read 授予 ⇒ 在任何仓储访问之前 ErrForbidden。
func TestAdminPaymentIntentExportServiceForbiddenWithoutGrant(t *testing.T) {
	repository := &paymentIntentExportRepositoryFake{sample: adminPaymentIntentReadSample()}
	service, err := NewAdminPaymentIntentExportService(repository)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	authorization, err := auth.NewAuthorization(
		[]string{permissionMerchantRead},
		[]auth.PermissionGrant{{
			Permission: permissionMerchantRead,
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	got := service.Export(context.Background(), authorization, OrderListFilter{}, func(PaymentIntent) error {
		t.Fatalf("emit must not be called when forbidden")
		return nil
	})
	if got != ErrForbidden {
		t.Fatalf("Export err=%v want ErrForbidden", got)
	}
	if repository.calls != 0 {
		t.Fatalf("repository calls=%d want 0", repository.calls)
	}
}

// 服务层：满批推进后遇不足量批次 ⇒ 判定耗尽并干净停止；游标严格前进。
func TestAdminPaymentIntentExportServiceKeysetLoopAndExhaustion(t *testing.T) {
	repository := &paymentIntentExportPartialRepositoryFake{
		batches: [][]PaymentIntent{
			exportSampleBatch(3, 0),
			exportSampleBatch(3, 3),
			exportSampleBatch(1, 6), // 不足 batchSize(3) ⇒ 耗尽
		},
	}
	service, err := newAdminPaymentIntentExportService(repository, 3, maxExportRows)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	authorization := adminPaymentIntentExportPlatformAuthorization(t)

	var emitted []PaymentIntent
	got := service.Export(context.Background(), authorization, OrderListFilter{}, func(item PaymentIntent) error {
		emitted = append(emitted, item)
		return nil
	})
	if got != nil {
		t.Fatalf("Export err=%v want nil", got)
	}
	if len(emitted) != 7 {
		t.Fatalf("emitted=%d want 7", len(emitted))
	}
	if repository.calls != 3 {
		t.Fatalf("repository calls=%d want 3", repository.calls)
	}
	wantAfter := []string{"", exportTestPaymentID(2), exportTestPaymentID(5)}
	if len(repository.gotAfter) != len(wantAfter) {
		t.Fatalf("gotAfter=%#v want %#v", repository.gotAfter, wantAfter)
	}
	for index := range wantAfter {
		if repository.gotAfter[index] != wantAfter[index] {
			t.Fatalf("gotAfter[%d]=%q want %q", index, repository.gotAfter[index], wantAfter[index])
		}
	}
}

type paymentIntentExportPartialRepositoryFake struct {
	batches  [][]PaymentIntent
	calls    int
	gotAfter []string
}

func (fake *paymentIntentExportPartialRepositoryFake) ExportPaymentIntentBatch(
	_ context.Context,
	_ AuthorizationScope,
	after string,
	_ int,
	_ OrderListFilter,
) ([]PaymentIntent, error) {
	fake.gotAfter = append(fake.gotAfter, after)
	if fake.calls >= len(fake.batches) {
		fake.calls++
		return nil, nil
	}
	batch := fake.batches[fake.calls]
	fake.calls++
	return batch, nil
}

func exportSampleBatch(count int, startSequence int) []PaymentIntent {
	items := make([]PaymentIntent, count)
	for index := range items {
		item := exportValidSampleIntent()
		item.PaymentID = exportTestPaymentID(startSequence + index)
		items[index] = item
	}
	return items
}

func exportValidSampleIntent() PaymentIntent {
	sample := adminPaymentIntentReadSample()
	return sample
}

func adminPaymentIntentExportPlatformAuthorization(t *testing.T) *auth.Authorization {
	t.Helper()
	authorization, err := auth.NewAuthorization(
		[]string{permissionInvoiceRead},
		[]auth.PermissionGrant{{
			Permission: permissionInvoiceRead,
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatalf("construct authorization: %v", err)
	}
	return authorization
}
