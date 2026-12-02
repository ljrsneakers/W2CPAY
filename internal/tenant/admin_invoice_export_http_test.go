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

const adminInvoiceExportPath = "/api/admin/v1/invoices/export"

// adminInvoiceExporterFake 是流式导出处理器的边界替身：按序对每个配置项调用 emit，
// 然后返回配置的 err。三种模式合一：
//   - items 空 + err!=nil：产出第一行前失败（映射为 HTTP 错误码）；
//   - items 非空 + err==nil：正常流式；
//   - items 非空 + err!=nil：流式中途失败（处理器应中断连接）。
type adminInvoiceExporterFake struct {
	items     []Invoice
	err       error
	calls     int
	gotAuth   *auth.Authorization
	gotFilter OrderListFilter
}

func (fake *adminInvoiceExporterFake) Export(
	_ context.Context,
	authorization *auth.Authorization,
	filter OrderListFilter,
	emit func(Invoice) error,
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

// invoiceExportRepositoryFake 永远返回一个“满批”的、invoice_no 严格升序的有效发票
// （除非配置了 err），从不耗尽——用于验证服务层硬上界（cap）能在无界数据源上干净停止。
// 它记录每次收到的 after 以核对 keyset 严格前进。
type invoiceExportRepositoryFake struct {
	sample   Invoice
	err      error
	calls    int
	counter  int
	gotAfter []string
}

func (fake *invoiceExportRepositoryFake) ExportInvoiceBatch(
	_ context.Context,
	_ AuthorizationScope,
	after string,
	batchSize int,
	_ OrderListFilter,
) ([]Invoice, error) {
	fake.calls++
	fake.gotAfter = append(fake.gotAfter, after)
	if fake.err != nil {
		return nil, fake.err
	}
	items := make([]Invoice, batchSize)
	for index := range items {
		item := fake.sample
		item.InvoiceNo = exportTestInvoiceNo(fake.counter)
		fake.counter++
		items[index] = item
	}
	return items, nil
}

// exportTestInvoiceNo 将一个单调递增序号编码为合法且按字典序严格升序的发票号：
// inv_ 前缀 + 16 位定宽、左填 '0' 的 Crockford base32（不含 I/L/O/U）。定宽 + 左填
// 最低位字符 '0' 保证序号升序 ⇒ 字符串升序，从而满足仓储 keyset 语义，且长度 20 落在
// validateInvoiceNo 的 8..40 范围、字符集合法。
func exportTestInvoiceNo(sequence int) string {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var suffix [16]byte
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
	return "inv_" + string(suffix[:])
}

func newAdminInvoiceExportTestHandler(
	t *testing.T,
	exporter AdminInvoiceExporter,
	principals auth.AdminRequestPrincipalProvider,
) *AdminInvoiceExportHTTPHandler {
	t.Helper()
	handler, err := NewAdminInvoiceExportHTTPHandler(
		exporter,
		principals,
		AdminReadHTTPOptions{OperationTimeout: time.Second},
	)
	if err != nil {
		t.Fatalf("construct invoice export handler: %v", err)
	}
	return handler
}

func TestAdminInvoiceExportHTTPStreamsNDJSON(t *testing.T) {
	authorization := adminInvoiceReadTestAuthorization(t)
	first := adminInvoiceReadSampleInvoice()
	first.InvoiceNo = exportTestInvoiceNo(1)
	second := adminInvoiceReadSampleInvoice()
	second.InvoiceNo = exportTestInvoiceNo(2)
	third := adminInvoiceReadSampleInvoice()
	third.InvoiceNo = exportTestInvoiceNo(3)
	exporter := &adminInvoiceExporterFake{
		items: []Invoice{first, second, third},
	}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: authorization},
	}
	handler := newAdminInvoiceExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminInvoiceExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportInvoices(recorder, request)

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
	assertInvoiceResponseHasNoInternalLeak(t, body)
	lines := splitNDJSONLines(body)
	if len(lines) != 3 {
		t.Fatalf("want 3 NDJSON lines, got %d: %q", len(lines), body)
	}
	wantNos := []string{first.InvoiceNo, second.InvoiceNo, third.InvoiceNo}
	for index, line := range lines {
		var invoice struct {
			InvoiceNo             string `json:"invoice_no"`
			PaymentID             string `json:"payment_id"`
			Status                string `json:"status"`
			FundingOutcome        string `json:"funding_outcome"`
			ExpectedPaymentAmount string `json:"expected_payment_amount"`
		}
		if err := json.Unmarshal([]byte(line), &invoice); err != nil {
			t.Fatalf("line %d not valid JSON: %v (%q)", index, err, line)
		}
		if invoice.InvoiceNo != wantNos[index] ||
			invoice.PaymentID != "pay_public0001" ||
			invoice.Status != "PENDING" ||
			invoice.FundingOutcome != "NONE" ||
			invoice.ExpectedPaymentAmount != "100.120000000000000000" {
			t.Fatalf("line %d unexpected: %#v", index, invoice)
		}
	}
}

// 授权范围只从主体授权快照推导：合法过滤参数只被消费为收窄结果的过滤（不改变授权），
// 导出器收到的仍是主体解析出的同一个 Authorization；企图放大范围的未知查询参数在白
// 名单下直接被拒（400，导出器从不运行），绝无静默放大范围的可能。
func TestAdminInvoiceExportHTTPScopeNotFromQuery(t *testing.T) {
	authorization := adminInvoiceReadTestAuthorization(t)
	sample := adminInvoiceReadSampleInvoice()
	exporter := &adminInvoiceExporterFake{items: []Invoice{sample}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: authorization},
	}
	handler := newAdminInvoiceExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(
		http.MethodGet,
		adminInvoiceExportPath+"?status=PAID",
		nil,
	)
	recorder := httptest.NewRecorder()
	handler.ExportInvoices(recorder, request)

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

	widenExporter := &adminInvoiceExporterFake{items: []Invoice{sample}}
	widenHandler := newAdminInvoiceExportTestHandler(t, widenExporter, principals)
	widenRequest := httptest.NewRequest(
		http.MethodGet,
		adminInvoiceExportPath+"?merchant_no=m_evil&platform=true&scope=platform",
		nil,
	)
	widenRecorder := httptest.NewRecorder()
	widenHandler.ExportInvoices(widenRecorder, widenRequest)

	if widenRecorder.Code != http.StatusBadRequest {
		t.Fatalf("scope-widening params: status=%d want 400 body=%q", widenRecorder.Code, widenRecorder.Body.String())
	}
	if widenExporter.calls != 0 {
		t.Fatalf("scope-widening params: exporter calls=%d want 0", widenExporter.calls)
	}
}

// 合法过滤参数经 HTTP 层白名单解析后原样传入导出器（只收窄结果，绝不参与范围计算）。
func TestAdminInvoiceExportHTTPAppliesFilter(t *testing.T) {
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
			authorization := adminInvoiceReadTestAuthorization(t)
			sample := adminInvoiceReadSampleInvoice()
			exporter := &adminInvoiceExporterFake{items: []Invoice{sample}}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{Authorization: authorization},
			}
			handler := newAdminInvoiceExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(
				http.MethodGet,
				adminInvoiceExportPath+testCase.query,
				nil,
			)
			recorder := httptest.NewRecorder()
			handler.ExportInvoices(recorder, request)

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

// 非法过滤参数以及导出端点不支持的未知查询参数（无 limit/cursor 分页参数），一律在
// 写出任何流式字节之前拒为 400，且导出器绝不被调用。
func TestAdminInvoiceExportHTTPRejectsInvalidFilter(t *testing.T) {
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
			exporter := &adminInvoiceExporterFake{
				items: []Invoice{adminInvoiceReadSampleInvoice()},
			}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{
					Authorization: adminInvoiceReadTestAuthorization(t),
				},
			}
			handler := newAdminInvoiceExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(
				http.MethodGet,
				adminInvoiceExportPath+testCase.query,
				nil,
			)
			recorder := httptest.NewRecorder()
			handler.ExportInvoices(recorder, request)

			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%q", recorder.Code, recorder.Body.String())
			}
			if exporter.calls != 0 {
				t.Fatalf("exporter calls=%d want 0 (invalid filter must reject pre-stream)", exporter.calls)
			}
			assertInvoiceResponseHasNoInternalLeak(t, recorder.Body.String())
		})
	}
}

// 硬上界（cap）：用永不耗尽的满批仓储 + 较小的 maxRows，经真实服务驱动，断言导出在
// cap 处干净停止，输出行数恰等于 cap，且仓储调用次数有界、keyset 严格前进。
func TestAdminInvoiceExportHTTPStopsAtCap(t *testing.T) {
	const testBatchSize = 4
	const testMaxRows = 10

	authorization := adminInvoiceReadTestAuthorization(t)
	repository := &invoiceExportRepositoryFake{sample: adminInvoiceReadSampleInvoice()}
	service, err := newAdminInvoiceExportService(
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
	handler := newAdminInvoiceExportTestHandler(t, service, principals)

	request := httptest.NewRequest(http.MethodGet, adminInvoiceExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportInvoices(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	assertInvoiceResponseHasNoInternalLeak(t, body)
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
func TestAdminInvoiceExportHTTPServiceErrorMapping(t *testing.T) {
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
			exporter := &adminInvoiceExporterFake{err: testCase.err}
			principals := &adminReadPrincipalProviderFake{
				principal: auth.AdminRequestPrincipal{
					Authorization: adminInvoiceReadTestAuthorization(t),
				},
			}
			handler := newAdminInvoiceExportTestHandler(t, exporter, principals)

			request := httptest.NewRequest(http.MethodGet, adminInvoiceExportPath, nil)
			recorder := httptest.NewRecorder()
			handler.ExportInvoices(recorder, request)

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

// 依赖不可用（503）：主体解析失败 ⇒ 503，且导出器从未被调用。
func TestAdminInvoiceExportHTTPDependencyUnavailable(t *testing.T) {
	exporter := &adminInvoiceExporterFake{items: []Invoice{adminInvoiceReadSampleInvoice()}}
	principals := &adminReadPrincipalProviderFake{err: context.DeadlineExceeded}
	handler := newAdminInvoiceExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminInvoiceExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportInvoices(recorder, request)

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d want 503 body=%q", recorder.Code, recorder.Body.String())
	}
	if exporter.calls != 0 {
		t.Fatalf("exporter calls=%d want 0 (must not run when principal unresolved)", exporter.calls)
	}
}

// 非 GET 在主体解析与服务层之前即被拒（405 + Allow: GET）。
func TestAdminInvoiceExportHTTPRejectsNonGET(t *testing.T) {
	exporter := &adminInvoiceExporterFake{items: []Invoice{adminInvoiceReadSampleInvoice()}}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: adminInvoiceReadTestAuthorization(t),
		},
	}
	handler := newAdminInvoiceExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodPost, adminInvoiceExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportInvoices(recorder, request)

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
func TestAdminInvoiceExportHTTPMidStreamErrorAborts(t *testing.T) {
	authorization := adminInvoiceReadTestAuthorization(t)
	sample := adminInvoiceReadSampleInvoice()
	exporter := &adminInvoiceExporterFake{
		items: []Invoice{sample},
		err:   ErrUnavailable,
	}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{Authorization: authorization},
	}
	handler := newAdminInvoiceExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminInvoiceExportPath, nil)
	recorder := httptest.NewRecorder()

	defer func() {
		recovered := recover()
		if recovered != http.ErrAbortHandler {
			t.Fatalf("want panic http.ErrAbortHandler, got %v", recovered)
		}
		if recorder.Code != http.StatusOK {
			t.Fatalf("status=%d want 200 (headers already sent before abort)", recorder.Code)
		}
		if !strings.Contains(recorder.Body.String(), sample.InvoiceNo) {
			t.Fatalf("first streamed line missing before abort: %q", recorder.Body.String())
		}
	}()
	handler.ExportInvoices(recorder, request)
	t.Fatalf("expected ExportInvoices to panic with http.ErrAbortHandler")
}

// 零授权行 + 无错误：以格式良好的空 NDJSON 200 收尾。
func TestAdminInvoiceExportHTTPZeroRowsIsEmpty200(t *testing.T) {
	exporter := &adminInvoiceExporterFake{}
	principals := &adminReadPrincipalProviderFake{
		principal: auth.AdminRequestPrincipal{
			Authorization: adminInvoiceReadTestAuthorization(t),
		},
	}
	handler := newAdminInvoiceExportTestHandler(t, exporter, principals)

	request := httptest.NewRequest(http.MethodGet, adminInvoiceExportPath, nil)
	recorder := httptest.NewRecorder()
	handler.ExportInvoices(recorder, request)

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
func TestNewAdminInvoiceExportHTTPHandlerRejectsInvalidConfig(t *testing.T) {
	principals := &adminReadPrincipalProviderFake{}
	exporter := &adminInvoiceExporterFake{}
	cases := []struct {
		name     string
		exporter AdminInvoiceExporter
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
			_, err := NewAdminInvoiceExportHTTPHandler(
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
func TestAdminInvoiceExportServiceForbiddenWithoutGrant(t *testing.T) {
	repository := &invoiceExportRepositoryFake{sample: adminInvoiceReadSampleInvoice()}
	service, err := NewAdminInvoiceExportService(repository)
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
	got := service.Export(context.Background(), authorization, OrderListFilter{}, func(Invoice) error {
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
func TestAdminInvoiceExportServiceKeysetLoopAndExhaustion(t *testing.T) {
	repository := &invoiceExportPartialRepositoryFake{
		batches: [][]Invoice{
			exportSampleInvoiceBatch(3, 0),
			exportSampleInvoiceBatch(3, 3),
			exportSampleInvoiceBatch(1, 6), // 不足 batchSize(3) ⇒ 耗尽
		},
	}
	service, err := newAdminInvoiceExportService(repository, 3, maxExportRows)
	if err != nil {
		t.Fatalf("construct service: %v", err)
	}
	authorization := adminInvoiceReadTestAuthorization(t)

	var emitted []Invoice
	got := service.Export(context.Background(), authorization, OrderListFilter{}, func(item Invoice) error {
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
	wantAfter := []string{"", exportTestInvoiceNo(2), exportTestInvoiceNo(5)}
	if len(repository.gotAfter) != len(wantAfter) {
		t.Fatalf("gotAfter=%#v want %#v", repository.gotAfter, wantAfter)
	}
	for index := range wantAfter {
		if repository.gotAfter[index] != wantAfter[index] {
			t.Fatalf("gotAfter[%d]=%q want %q", index, repository.gotAfter[index], wantAfter[index])
		}
	}
}

type invoiceExportPartialRepositoryFake struct {
	batches  [][]Invoice
	calls    int
	gotAfter []string
}

func (fake *invoiceExportPartialRepositoryFake) ExportInvoiceBatch(
	_ context.Context,
	_ AuthorizationScope,
	after string,
	_ int,
	_ OrderListFilter,
) ([]Invoice, error) {
	fake.gotAfter = append(fake.gotAfter, after)
	if fake.calls >= len(fake.batches) {
		fake.calls++
		return nil, nil
	}
	batch := fake.batches[fake.calls]
	fake.calls++
	return batch, nil
}

func exportSampleInvoiceBatch(count int, startSequence int) []Invoice {
	items := make([]Invoice, count)
	for index := range items {
		item := adminInvoiceReadSampleInvoice()
		item.InvoiceNo = exportTestInvoiceNo(startSequence + index)
		items[index] = item
	}
	return items
}
